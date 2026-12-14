//! Host-side mesh-backed invoke routing (bridge plan Phase A.2).
//!
//! A host with a configured mesh peer directory stops being a dead end for
//! connectors it does not run. Routing is local-first: a connector installed
//! on this host always executes here (answer stamped `host-backed`). When a
//! request names a connector that is not installed locally, the host routes
//! it to the peer whose signed advertisement offers it (the HRW-elected holder
//! for `singleton_writer` connectors, an HRW-ranked advertiser otherwise),
//! forwards it in a signed [`MeshForwardEnvelope`], verifies the signed
//! [`MeshForwardReply`], and stamps the answer `mesh-backed` with the
//! executor's node id. A candidate that fails *before* the request could have
//! been delivered is skipped in favour of the next ranked advertiser; a
//! forward whose outcome is unknown is never retried elsewhere, so
//! non-idempotent operations cannot double-execute. Unsigned HTTP refusals
//! are also ambiguous: an intermediary can fail after execution, and a replay
//! refusal can mean an earlier delivery already executed.
//!
//! Discovery uses a shared refresh with bounded concurrency and a total
//! deadline. Failed peers are briefly negative-cached; inventories are always
//! authenticated and must remain within their signed freshness window.
//! Outbound RPCs share router-wide, per-peer, and serialized-request-byte
//! ceilings. Admission is fail-fast before network I/O, with no waiter queue;
//! cancellation releases reservations, including while reading a reply.
//! Environment-configured hosts sync accepted inbound nonces to a durable
//! journal before dispatch, preserving replay rejection across restarts.
//! Optional owner-signed membership pins the mesh identity and owner roots,
//! persists accepted generations, and refuses new mesh work after expiration.
//! File-backed signed membership hot-reloads complete peer snapshots, including
//! additions, removals, key rotations, and endpoint changes. Checkpoint commits
//! precede publication; replay journals and resource reservations are not reset.
//! In-flight calls retain authority across published renewals and unrelated peer
//! changes. Removing their peer or changing its key/endpoint fences the call,
//! including remove/re-add and rotate/restore sequences. Once delivery may have
//! occurred, an authority failure is never retry-safe. Expiration and checkpoint
//! publication/storage fences still apply to every request.
//! Pending outbound requests recheck authority on every transport poll and at
//! least every 100 ms while stalled. A membership publication pauses transport
//! progress within the original deadline; unrelated completed renewals resume
//! the same request. Revocation drops the owned transport and its reservations,
//! without implying that already delivered provider effects were rolled back.
//!
//! Configuration (all three are required together; a partial configuration
//! is a startup error rather than a silent single-host fallback):
//!
//! - `FCP_HOST_MESH_NODE_ID` — this node's mesh id (defaults to
//!   `FCP_HOST_HRW_LEASE_LOCAL_NODE` when that is set).
//! - `FCP_HOST_MESH_SIGNING_KEY_FILE` — file holding this node's hex-encoded
//!   32-byte Ed25519 secret key.
//! - `FCP_HOST_MESH_PEERS` or `FCP_HOST_MESH_PEERS_FILE` — JSON array of
//!   `{ "node_id", "endpoint", "public_key_hex" }` peer entries.
//! - `FCP_HOST_MESH_FORWARD_TIMEOUT_MS` (optional) — per-forward deadline.
//! - `FCP_HOST_MESH_FORWARD_MAX_IN_FLIGHT` (optional, default 32).
//! - `FCP_HOST_MESH_FORWARD_MAX_PER_PEER` (optional, default 4).
//! - `FCP_HOST_MESH_FORWARD_MAX_REQUEST_BYTES` (optional, default 64 MiB).
//! - `FCP_HOST_MESH_REPLAY_JOURNAL` (optional) — persistent journal path;
//!   defaults to the signing-key filename with `.mesh-replay` appended.
//! - `FCP_HOST_MESH_ID`, `FCP_HOST_MESH_DIRECTORY_OWNER_KEYS`, and
//!   `FCP_HOST_MESH_DIRECTORY_STATE` select owner-signed membership together.
//!   The peer source then contains a signed directory rather than a raw array.

use std::future::{Future, poll_fn};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fcp_core::{HolderProof, InvokeRequest, TailscaleNodeId};
use fcp_crypto::ed25519::{Ed25519Signature, Ed25519SigningKey};
use fcp_mesh::invoke_route::{
    AdvertisedConnector, DEFAULT_MESH_FORWARD_MAX_SKEW_MS, DEFAULT_MESH_FORWARD_REPLAY_CAPACITY,
    MeshForwardBody, MeshForwardEnvelope, MeshForwardError, MeshForwardReplayGuard,
    MeshForwardReply, MeshPeer, MeshPeerAdvertisement, MeshPeerDirectory,
};
use zeroize::Zeroizing;

pub use crate::mesh_replay::MESH_REPLAY_JOURNAL_ENV;
use crate::mesh_replay::{
    DurableMeshReplayGuard, VerifiedMeshReplayNonce, companion, replay_unavailable,
};
use crate::{HostError, HostResult};

mod admission;
/// Independent witnesses for the host's durable audit journal.
pub mod audit_evidence;
mod directory;
mod discovery;
mod inbound;
mod inventory;
/// Bilateral, challenge-bound proofs of signed policy bundle custody.
pub mod policy_evidence;
mod artifact_placement;

use inbound::InboundReplayWorker;

#[cfg(all(test, unix))]
mod inbound_tests;

use admission::{ForwardControl, LIMIT_ENV_KEYS};
pub use admission::{
    MESH_FORWARD_MAX_IN_FLIGHT_ENV, MESH_FORWARD_MAX_PER_PEER_ENV,
    MESH_FORWARD_MAX_REQUEST_BYTES_ENV, MeshForwardLimits, MeshForwardUsage,
};
use directory::{DIRECTORY_ENV_KEYS, DirectoryGuard, PeerSnapshot};
pub use directory::{
    MESH_DIRECTORY_ID_ENV, MESH_DIRECTORY_OWNER_KEYS_ENV, MESH_DIRECTORY_STATE_ENV,
};
use discovery::PeerDiscovery;
pub use artifact_placement::MeshArtifactPlacement;
pub use inventory::{
    MESH_INVENTORY_ROUTE, MESH_INVENTORY_SCHEMA_VERSION, MeshInventoryConnector,
    MeshInventoryMembershipStatus, MeshInventoryNode, MeshInventoryResponse, MeshInventoryStatus,
};

/// Env var naming this node's mesh id.
pub const MESH_NODE_ID_ENV: &str = "FCP_HOST_MESH_NODE_ID";
/// Env var naming the file that holds this node's mesh signing key.
pub const MESH_SIGNING_KEY_FILE_ENV: &str = "FCP_HOST_MESH_SIGNING_KEY_FILE";
/// Env var holding the peer directory JSON inline.
pub const MESH_PEERS_ENV: &str = "FCP_HOST_MESH_PEERS";
/// Env var naming a file holding the peer directory JSON.
pub const MESH_PEERS_FILE_ENV: &str = "FCP_HOST_MESH_PEERS_FILE";
/// Env var overriding the per-forward deadline in milliseconds.
pub const MESH_FORWARD_TIMEOUT_MS_ENV: &str = "FCP_HOST_MESH_FORWARD_TIMEOUT_MS";
/// HRW local-node env var reused as the default mesh node id.
const HRW_LOCAL_NODE_ENV: &str = "FCP_HOST_HRW_LEASE_LOCAL_NODE";

/// Peer-facing route accepting signed forward envelopes.
pub const MESH_FORWARD_ROUTE: &str = "/rpc/mesh/forward";
/// Peer-facing route serving this node's signed advertisement.
pub const MESH_ADVERTISEMENT_ROUTE: &str = "/rpc/mesh/advertisement";

const DEFAULT_FORWARD_TIMEOUT: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const ADVERTISEMENT_FETCH_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REPLY_BYTES: usize = 16 * 1024 * 1024;
const CANCELLATION_FORWARD_TIMEOUT: Duration = Duration::from_secs(5);
const FORWARD_AUTHORITY_RECHECK_INTERVAL: Duration = Duration::from_millis(100);
const CANCELLATION_FORWARD_LIMITS: MeshForwardLimits = MeshForwardLimits {
    max_in_flight: 4,
    max_per_peer: 2,
    max_request_bytes: 128 * 1024,
    max_response_bytes: 4 * MAX_REPLY_BYTES,
};
// Invocations and subscription renewals can wait for consumer credit. Polling
// and settling that credit must remain possible when either work class is full.
// Each lane retains the normal transport's worst-case reply reservation.
const STREAM_FORWARD_LIMITS: MeshForwardLimits = MeshForwardLimits {
    max_in_flight: 4,
    max_per_peer: 2,
    max_request_bytes: 512 * 1024,
    max_response_bytes: 4 * MAX_REPLY_BYTES,
};

/// Continuous transport authority for an already admitted forwarded invocation.
///
/// This retains the origin's exact pre-journal peer incarnation independently of
/// cancellation metadata or capability-holder identity. It grants no capability
/// to invoke a connector and carries no request body or credential material.
#[derive(Clone, Debug)]
pub struct MeshInvokeOrigin {
    router: Arc<MeshRouter>,
    snapshot: Arc<PeerSnapshot>,
}

impl MeshInvokeOrigin {
    /// Recheck membership after local admission, persistence or preparation waits.
    ///
    /// # Errors
    /// Refuses unavailable or expired membership and any removal or key/endpoint
    /// change of the originally authenticated origin, including remove/re-add.
    /// An unrelated peer update or continuous renewal preserves this authority.
    pub fn require_current(&self) -> Result<(), MeshForwardError> {
        self.router.ensure_current_peer(&self.snapshot)
    }

    /// Check immediately before runtime command selection without blocking.
    ///
    /// No disk access, signature verification or blocking lock acquisition occurs.
    /// Contention or poisoning of the publication lock conservatively returns
    /// false; this is an inability to establish authority, not proof of revocation.
    /// A completed unrelated publication still preserves the captured peer epoch.
    #[must_use]
    pub fn is_current_for_dispatch(&self) -> bool {
        self.router
            .membership
            .as_ref()
            .map_or_else(
                || {
                    self.router
                        .ensure_current_directory(self.snapshot.directory())
                },
                |membership| membership.check_peer_snapshot_for_dispatch(&self.snapshot),
            )
            .is_ok()
    }
}

/// Continuous origin authority for one already admitted cancellation envelope.
/// The guard carries no cancellation capability; the executor must verify that
/// separately and recheck this guard immediately before changing an operation.
#[derive(Debug)]
pub struct MeshCancellationOrigin {
    snapshot: PeerSnapshot,
    request_signing_bytes: Vec<u8>,
    router_directory: Arc<MeshPeerDirectory>,
}

/// A peer's continuous authority and confidential endpoint for state transfer.
///
/// This only authenticates transport. A separately configured state-transfer
/// grant must authorize the exact connector, zone, instance and root.
#[derive(Debug)]
pub struct MeshStateTransferPeer {
    node_id: TailscaleNodeId,
    snapshot: PeerSnapshot,
}

fn require_confidential_endpoint(endpoint: &str) -> Result<(), MeshForwardError> {
    let endpoint = url::Url::parse(endpoint).map_err(|_| MeshForwardError::Malformed {
        field: "confidential_peer_endpoint",
        detail: "confidential forwarding requires a valid peer endpoint".to_owned(),
    })?;
    let local_http = endpoint.scheme() == "http"
        && match endpoint.host() {
            Some(url::Host::Ipv4(address)) => address.is_loopback(),
            Some(url::Host::Ipv6(address)) => address.is_loopback(),
            _ => false,
        };
    if endpoint.scheme() == "https" || local_http {
        Ok(())
    } else {
        Err(MeshForwardError::Malformed {
            field: "confidential_peer_endpoint",
            detail: "confidential forwarding requires HTTPS or literal loopback HTTP".to_owned(),
        })
    }
}

/// Current Unix time in milliseconds.
#[must_use]
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Parsed mesh routing configuration.
pub struct MeshRoutingSettings {
    /// This node's mesh id.
    pub node_id: TailscaleNodeId,
    /// This node's mesh signing key.
    pub signing_key: Ed25519SigningKey,
    /// Peer directory JSON.
    pub peers_json: String,
    /// Per-forward deadline.
    pub forward_timeout: Duration,
}

impl std::fmt::Debug for MeshRoutingSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshRoutingSettings")
            .field("node_id", &self.node_id)
            .field("signing_key", &"<redacted>")
            .field("forward_timeout", &self.forward_timeout)
            .finish_non_exhaustive()
    }
}

impl MeshRoutingSettings {
    /// Read settings from the process environment.
    ///
    /// # Errors
    ///
    /// See [`Self::from_lookup`].
    pub fn from_env() -> HostResult<Option<Self>> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Read settings through `lookup` (env-var name → value).
    ///
    /// Returns `Ok(None)` when none of the mesh variables are set (a
    /// host-first deployment).
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidFilter`] when the configuration is partial
    /// or any value is malformed, so a misconfigured mesh node refuses to
    /// start instead of silently serving host-first answers.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> HostResult<Option<Self>> {
        let read = |name: &str| {
            lookup(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let explicit_node = read(MESH_NODE_ID_ENV);
        let key_file = read(MESH_SIGNING_KEY_FILE_ENV);
        let peers_inline = read(MESH_PEERS_ENV);
        let peers_file = read(MESH_PEERS_FILE_ENV);
        let timeout_raw = read(MESH_FORWARD_TIMEOUT_MS_ENV);

        let any_mesh_setting = explicit_node.is_some()
            || key_file.is_some()
            || peers_inline.is_some()
            || peers_file.is_some()
            || timeout_raw.is_some()
            || LIMIT_ENV_KEYS.iter().any(|name| lookup(name).is_some())
            || DIRECTORY_ENV_KEYS.iter().any(|name| lookup(name).is_some())
            || lookup(MESH_REPLAY_JOURNAL_ENV).is_some();
        if !any_mesh_setting {
            return Ok(None);
        }
        let invalid = |message: String| HostError::InvalidFilter(message);

        let node_raw = explicit_node
            .or_else(|| read(HRW_LOCAL_NODE_ENV))
            .ok_or_else(|| {
                invalid(format!(
                    "mesh routing requires {MESH_NODE_ID_ENV} (or {HRW_LOCAL_NODE_ENV})"
                ))
            })?;
        let node_id = TailscaleNodeId::try_new(node_raw.clone()).map_err(|error| {
            invalid(format!("invalid {MESH_NODE_ID_ENV} `{node_raw}`: {error}"))
        })?;

        let key_file = key_file
            .ok_or_else(|| invalid(format!("mesh routing requires {MESH_SIGNING_KEY_FILE_ENV}")))?;
        let signing_key = read_signing_key_file(Path::new(&key_file))?;

        let peers_json = match (peers_inline, peers_file) {
            (Some(_), Some(_)) => {
                return Err(invalid(format!(
                    "set only one of {MESH_PEERS_ENV} and {MESH_PEERS_FILE_ENV}"
                )));
            }
            (Some(inline), None) => inline,
            (None, Some(path)) => directory::read_peer_file(Path::new(&path))?,
            (None, None) => {
                return Err(invalid(format!(
                    "mesh routing requires {MESH_PEERS_ENV} or {MESH_PEERS_FILE_ENV}"
                )));
            }
        };
        if peers_json.len() > fcp_mesh::peer_manifest::MAX_SIGNED_MESH_PEER_DIRECTORY_BYTES {
            return Err(invalid(
                "peer directory source exceeds its byte limit".to_owned(),
            ));
        }

        let forward_timeout = match timeout_raw {
            None => DEFAULT_FORWARD_TIMEOUT,
            Some(raw) => {
                let millis: u64 = raw.parse().map_err(|error| {
                    invalid(format!(
                        "invalid {MESH_FORWARD_TIMEOUT_MS_ENV} `{raw}`: {error}"
                    ))
                })?;
                if millis == 0 {
                    return Err(invalid(format!(
                        "{MESH_FORWARD_TIMEOUT_MS_ENV} must be > 0"
                    )));
                }
                Duration::from_millis(millis)
            }
        };

        Ok(Some(Self {
            node_id,
            signing_key,
            peers_json,
            forward_timeout,
        }))
    }
}

fn read_signing_key_file(path: &Path) -> HostResult<Ed25519SigningKey> {
    let contents = Zeroizing::new(std::fs::read_to_string(path).map_err(|error| {
        HostError::InvalidFilter(format!(
            "cannot read {MESH_SIGNING_KEY_FILE_ENV} `{}`: {error}",
            path.display()
        ))
    })?);
    let bytes = Zeroizing::new(hex::decode(contents.trim()).map_err(|_| {
        HostError::InvalidFilter(format!(
            "{MESH_SIGNING_KEY_FILE_ENV} `{}` must contain a hex-encoded 32-byte Ed25519 secret key",
            path.display()
        ))
    })?);
    let secret: Zeroizing<[u8; 32]> =
        Zeroizing::new(bytes.as_slice().try_into().map_err(|_| {
            HostError::InvalidFilter(format!(
                "{MESH_SIGNING_KEY_FILE_ENV} `{}` must hold exactly 32 bytes, got {}",
                path.display(),
                bytes.len()
            ))
        })?);
    Ed25519SigningKey::from_bytes(&secret).map_err(|error| {
        HostError::InvalidFilter(format!(
            "{MESH_SIGNING_KEY_FILE_ENV} `{}` is not a valid Ed25519 key: {error}",
            path.display()
        ))
    })
}

/// Why a forward did not produce a verified reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshForwardFailure {
    /// The request never reached the peer (admission/connect/build failure).
    NotDelivered {
        /// Target peer.
        peer: String,
        /// Redaction-safe detail.
        detail: String,
    },
    /// An unsigned HTTP response refused the forward. This does not prove
    /// that execution did not occur, so it must not permit failover.
    Rejected {
        /// Target peer.
        peer: String,
        /// HTTP status of the refusal.
        status: u16,
        /// Redaction-safe explanation, never the unsigned response body.
        detail: String,
    },
    /// The request may have reached the peer; its outcome is unknown.
    OutcomeUnknown {
        /// Target peer.
        peer: String,
        /// Redaction-safe detail.
        detail: String,
    },
    /// The peer answered, but the reply failed verification.
    InvalidReply {
        /// Target peer.
        peer: String,
        /// Verification failure.
        error: MeshForwardError,
    },
}

impl MeshForwardFailure {
    /// Whether nothing can have executed on the peer, so trying another
    /// candidate (or the local connector) cannot double-execute.
    ///
    /// Neither an unsigned HTTP status nor a request-level transport error
    /// establishes this. In particular, HTTP 409 can reject a replay of an
    /// already-executed request, and a proxy can return 5xx after execution.
    #[must_use]
    pub const fn safe_to_retry(&self) -> bool {
        matches!(self, Self::NotDelivered { .. })
    }

    /// Target peer.
    #[must_use]
    pub fn peer(&self) -> &str {
        match self {
            Self::NotDelivered { peer, .. }
            | Self::Rejected { peer, .. }
            | Self::OutcomeUnknown { peer, .. }
            | Self::InvalidReply { peer, .. } => peer,
        }
    }

    /// One-line operator summary.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::NotDelivered { peer, detail } => format!("{peer}: not delivered ({detail})"),
            Self::Rejected {
                peer,
                status,
                detail,
            } => format!("{peer}: unsigned HTTP {status}; outcome unknown ({detail})"),
            Self::OutcomeUnknown { peer, detail } => format!("{peer}: outcome unknown ({detail})"),
            Self::InvalidReply { peer, error } => format!("{peer}: invalid reply ({error})"),
        }
    }
}

/// Mesh routing state shared by every host request.
pub struct MeshRouter {
    /// Optional per-zone signer pins and signed checkpoint feeds.
    pub audit_evidence: Option<Arc<audit_evidence::AuditEvidence>>,
    /// Optional pinned owners, local policy state and peer grants.
    pub policy_evidence: Option<Arc<policy_evidence::PolicyEvidence>>,
    // Static configuration and immutable local identity. Signed deployments
    // use the live directory guard for every routing/authentication decision.
    directory: Arc<MeshPeerDirectory>,
    empty_directory: Arc<MeshPeerDirectory>,
    signing_key: Ed25519SigningKey,
    replay_guard: Mutex<MeshForwardReplayGuard>,
    durable_replay: Option<Arc<Mutex<DurableMeshReplayGuard>>>,
    inbound_worker: Option<InboundReplayWorker>,
    advertisements: PeerDiscovery,
    forwards: ForwardControl,
    cancellations: ForwardControl,
    stream_polls: ForwardControl,
    stream_settlements: ForwardControl,
    client: reqwest::Client,
    forward_timeout: Duration,
    membership: Option<DirectoryGuard>,
}

const _: fn() = || {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<MeshRouter>();
    assert_send_sync::<MeshInvokeOrigin>();
};

impl std::fmt::Debug for MeshRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshRouter")
            .field("local_node", self.directory.local_node())
            .field("peer_count", &self.directory().len())
            .field("forward_limits", &self.forwards.limits())
            .field("cancellation_limits", &self.cancellations.limits())
            .field("stream_poll_limits", &self.stream_polls.limits())
            .field(
                "stream_settlement_limits",
                &self.stream_settlements.limits(),
            )
            .field("durable_replay", &self.durable_replay.is_some())
            .field("owner_signed_membership", &self.membership.is_some())
            .finish_non_exhaustive()
    }
}

impl MeshRouter {
    /// Build an embedded router with default outbound resource ceilings.
    ///
    /// This constructor has process-local replay protection. Persistent hosts
    /// must use [`Self::from_env`] or [`Self::with_replay_journal`] instead.
    ///
    /// # Errors
    ///
    /// See [`Self::with_forward_limits`].
    pub fn new(settings: MeshRoutingSettings) -> HostResult<Self> {
        Self::with_forward_limits(settings, MeshForwardLimits::default())
    }

    /// Build an embedded router with explicit outbound ceilings and volatile replay state.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidFilter`] for invalid limits or a peer
    /// directory, or [`HostError::Internal`] when the HTTP client cannot be built.
    pub fn with_forward_limits(
        settings: MeshRoutingSettings,
        limits: MeshForwardLimits,
    ) -> HostResult<Self> {
        let forwards = ForwardControl::new(limits)?;
        let cancellations = ForwardControl::new(CANCELLATION_FORWARD_LIMITS)?;
        let stream_polls = ForwardControl::new(STREAM_FORWARD_LIMITS)?;
        let stream_settlements = ForwardControl::new(STREAM_FORWARD_LIMITS)?;
        let directory = MeshPeerDirectory::from_json(settings.node_id, &settings.peers_json)
            .map_err(|error| HostError::InvalidFilter(error.to_string()))?;
        let empty_directory = MeshPeerDirectory::from_configs(directory.local_node().clone(), &[])
            .map_err(|error| HostError::InvalidFilter(error.to_string()))?;
        let client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(settings.forward_timeout)
            // Peer endpoints are explicit trust configuration. In particular,
            // the literal-loopback HTTP exception must never send credentials
            // through an ambient HTTP(S)_PROXY or ALL_PROXY intermediary.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            // Only the mesh layer may decide whether another delivery is safe.
            .retry(reqwest::retry::never())
            .build()
            .map_err(|error| {
                HostError::Internal(format!(
                    "mesh forward HTTP client could not be built: {error}"
                ))
            })?;
        Ok(Self {
            audit_evidence: None,
            policy_evidence: None,
            directory: Arc::new(directory),
            empty_directory: Arc::new(empty_directory),
            signing_key: settings.signing_key,
            replay_guard: Mutex::new(MeshForwardReplayGuard::new(
                DEFAULT_MESH_FORWARD_MAX_SKEW_MS,
                DEFAULT_MESH_FORWARD_REPLAY_CAPACITY,
            )),
            durable_replay: None,
            inbound_worker: None,
            advertisements: PeerDiscovery::new(),
            forwards,
            cancellations,
            stream_polls,
            stream_settlements,
            client,
            forward_timeout: settings.forward_timeout,
            membership: None,
        })
    }

    /// Build a router whose inbound admission survives executor restarts.
    ///
    /// The journal is synced before an accepted envelope can reach dispatch.
    /// The path and its companion lock must remain on trusted persistent storage
    /// for the lifetime of the node identity; see [`DurableMeshReplayGuard`].
    ///
    /// # Errors
    ///
    /// Returns configuration, locking, recovery, or storage errors. Never falls
    /// back to volatile replay protection when persistent admission is unavailable.
    pub fn with_replay_journal(
        settings: MeshRoutingSettings,
        limits: MeshForwardLimits,
        path: &Path,
    ) -> HostResult<Self> {
        let mut router = Self::with_forward_limits(settings, limits)?;
        let replay = DurableMeshReplayGuard::open(
            path,
            router.local_node(),
            DEFAULT_MESH_FORWARD_MAX_SKEW_MS,
            DEFAULT_MESH_FORWARD_REPLAY_CAPACITY,
            unix_now_ms(),
        )?;
        let replay = Arc::new(Mutex::new(replay));
        router.inbound_worker = Some(InboundReplayWorker::spawn(Arc::clone(&replay))?);
        router.durable_replay = Some(replay);
        Ok(router)
    }

    /// Build a router from the process environment, if configured.
    ///
    /// # Errors
    ///
    /// See [`Self::from_lookup`].
    pub fn from_env() -> HostResult<Option<Self>> {
        let mut router = Self::from_lookup(|name| std::env::var(name).ok())?;
        if let Some(audit) = audit_evidence::AuditEvidence::from_env()? {
            let mesh = router.as_mut().ok_or_else(|| {
                HostError::InvalidFilter("audit witnesses require a configured mesh".into())
            })?;
            mesh.audit_evidence = Some(Arc::new(audit));
        }
        if let Some(policy) = policy_evidence::PolicyEvidence::from_env()? {
            let mesh = router.as_mut().ok_or_else(|| {
                HostError::InvalidFilter("policy comparisons require a configured mesh".into())
            })?;
            mesh.policy_evidence = Some(Arc::new(policy));
        }
        Ok(router)
    }

    /// Load routing, trust, admission, and durable replay settings through one view.
    ///
    /// Environment-configured hosts always use persistent replay protection. The
    /// default journal is adjacent to the signing key; an explicit path supports
    /// read-only secret mounts with a separate writable state volume.
    /// Signed membership additionally verifies independent owner roots, pins
    /// this node's signing key, and commits a generation checkpoint before use.
    ///
    /// # Errors
    ///
    /// Returns a startup error for partial routing configuration, malformed
    /// resource limits, or unavailable replay storage, never a silent fallback.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> HostResult<Option<Self>> {
        let limits = MeshForwardLimits::from_lookup(&lookup)?;
        let Some(mut settings) = MeshRoutingSettings::from_lookup(&lookup)? else {
            return Ok(None);
        };
        let prepared = directory::prepare(&lookup, &mut settings)?;
        let path = if let Some(raw) = lookup(MESH_REPLAY_JOURNAL_ENV) {
            let value = raw.trim();
            if value.is_empty() {
                return Err(HostError::InvalidFilter(format!(
                    "{MESH_REPLAY_JOURNAL_ENV} must be a nonempty persistent file path"
                )));
            }
            PathBuf::from(value)
        } else {
            let key_file = lookup(MESH_SIGNING_KEY_FILE_ENV).ok_or_else(|| {
                HostError::InvalidFilter(format!(
                    "mesh replay protection requires {MESH_SIGNING_KEY_FILE_ENV}"
                ))
            })?;
            companion(Path::new(key_file.trim()), ".mesh-replay")
        };
        let mut router = Self::with_replay_journal(settings, limits, &path)?;
        router.membership = prepared
            .map(directory::PreparedDirectory::activate)
            .transpose()?;
        Ok(Some(router))
    }

    /// Whether inbound admission uses a persistent, exclusively held journal.
    #[must_use]
    pub const fn has_durable_replay(&self) -> bool {
        self.durable_replay.is_some()
    }

    /// Whether this router enforces owner-signed, persistently checkpointed membership.
    ///
    /// This reports the configured trust mode, not current availability. An
    /// expired signed directory remains signed-mode and refuses new mesh work.
    #[must_use]
    pub const fn has_owner_signed_membership(&self) -> bool {
        self.membership.is_some()
    }

    /// Verify a holder-bound capability proof against current owner-signed membership.
    ///
    /// The caller must supply the holder and JTI from an already verified capability
    /// token. This checks their binding to the request without consuming invocation
    /// or replay admission, so preflight can verify the same proof before execution.
    /// Static peer lists cannot authorize holder keys. The local signing key is
    /// eligible only because signed membership pins it during activation and reload.
    ///
    /// # Errors
    ///
    /// Rejects missing or mismatched proof evidence, an empty token JTI, unavailable
    /// owner-signed membership, unknown holders, invalid signatures, and holder
    /// authority that changes during verification. Errors omit token and proof bytes.
    pub fn verify_holder_proof(
        &self,
        request: &InvokeRequest,
        expected_holder: &str,
        token_jti: &[u8],
    ) -> Result<(), MeshForwardError> {
        if !self.has_owner_signed_membership() {
            return Err(MeshForwardError::Malformed {
                field: "holder_proof",
                detail: "holder proof requires owner-signed mesh membership".to_owned(),
            });
        }
        self.ensure_membership_valid()?;
        let proof = request
            .holder_proof
            .as_ref()
            .ok_or_else(|| MeshForwardError::Malformed {
                field: "holder_proof",
                detail: "holder-bound capability requires a holder proof".to_owned(),
            })?;
        if proof.holder_node.as_str() != expected_holder {
            return Err(MeshForwardError::Malformed {
                field: "holder_proof",
                detail: "proof holder does not match the verified capability holder".to_owned(),
            });
        }
        if token_jti.is_empty() {
            return Err(MeshForwardError::Malformed {
                field: "holder_proof",
                detail: "holder-bound capability requires a nonempty token JTI".to_owned(),
            });
        }
        let signable = HolderProof::signable_bytes(&request.id, &request.operation, token_jti);
        let signature = Ed25519Signature::from_bytes(&proof.signature);
        let invalid_signature = || MeshForwardError::SignatureInvalid {
            what: "holder proof",
            peer: proof.holder_node.as_str().to_owned(),
        };
        if &proof.holder_node == self.local_node() {
            self.signing_key
                .verifying_key()
                .verify(&signable, &signature)
                .map_err(|_| invalid_signature())?;
            return self.ensure_membership_valid();
        }
        let snapshot = self.trusted_peer(&proof.holder_node)?;
        let peer = snapshot
            .directory()
            .peer(&proof.holder_node)
            .ok_or_else(|| MeshForwardError::UnknownPeer(proof.holder_node.as_str().to_owned()))?;
        peer.verifying_key
            .verify(&signable, &signature)
            .map_err(|_| invalid_signature())?;
        self.ensure_current_peer(&snapshot)
    }

    fn ensure_membership_valid(&self) -> Result<(), MeshForwardError> {
        if let Some(membership) = &self.membership {
            membership.check()?;
        }
        Ok(())
    }

    fn trusted_directory(&self) -> Result<Arc<MeshPeerDirectory>, MeshForwardError> {
        self.membership.as_ref().map_or_else(
            || Ok(Arc::clone(&self.directory)),
            directory::DirectoryGuard::snapshot,
        )
    }

    fn trusted_peer(&self, node_id: &TailscaleNodeId) -> Result<PeerSnapshot, MeshForwardError> {
        self.membership.as_ref().map_or_else(
            || PeerSnapshot::unversioned(Arc::clone(&self.directory), node_id),
            |membership| membership.peer_snapshot(node_id),
        )
    }

    fn ensure_current_peer(&self, snapshot: &PeerSnapshot) -> Result<(), MeshForwardError> {
        self.membership.as_ref().map_or_else(
            || self.ensure_current_directory(snapshot.directory()),
            |membership| membership.check_peer_snapshot(snapshot),
        )
    }

    fn peer_transport_ready(&self, snapshot: &PeerSnapshot) -> Result<bool, MeshForwardError> {
        self.membership.as_ref().map_or_else(
            || self.ensure_current_peer(snapshot).map(|()| true),
            |membership| membership.peer_transport_ready(snapshot),
        )
    }

    fn ensure_current_directory(
        &self,
        snapshot: &Arc<MeshPeerDirectory>,
    ) -> Result<(), MeshForwardError> {
        let current = self.trusted_directory()?;
        if !Arc::ptr_eq(&current, snapshot) {
            return Err(MeshForwardError::Malformed {
                field: "peer_directory",
                detail: "membership generation changed while the request was in flight".to_owned(),
            });
        }
        Ok(())
    }

    fn finish_inbound_admission(
        &self,
        envelope: &MeshForwardEnvelope,
        snapshot: &PeerSnapshot,
    ) -> Result<(), MeshForwardError> {
        // Recheck after journal I/O without undoing a consumed nonce. An
        // unrelated directory update is not a revocation of this origin.
        envelope.verify(
            snapshot.directory(),
            unix_now_ms(),
            DEFAULT_MESH_FORWARD_MAX_SKEW_MS,
        )?;
        self.ensure_current_peer(snapshot)
    }

    /// Effective outbound resource ceilings.
    #[must_use]
    pub const fn forward_limits(&self) -> MeshForwardLimits {
        self.forwards.limits()
    }

    /// Atomic snapshot of active forwards; no payload or credential contents.
    ///
    /// # Errors
    ///
    /// Returns an error if admission state is poisoned rather than reporting
    /// invented free capacity.
    pub fn forward_usage(&self) -> HostResult<MeshForwardUsage> {
        self.forwards.snapshot()
    }

    /// Reserved cancellation capacity, independent of ordinary invoke traffic.
    ///
    /// # Errors
    /// Returns an error if the admission state is poisoned.
    pub fn cancellation_usage(&self) -> HostResult<MeshForwardUsage> {
        self.cancellations.snapshot()
    }

    /// Bind one admitted cancellation to this router and the origin's authority.
    /// Call only after `accept_inbound_async` has consumed the nonce.
    ///
    /// # Errors
    /// Rejects other methods, expired envelopes, invalid signatures and revoked peers.
    pub fn cancellation_origin(
        &self,
        envelope: &MeshForwardEnvelope,
    ) -> Result<MeshCancellationOrigin, MeshForwardError> {
        if !matches!(&envelope.body, MeshForwardBody::Cancel { .. }) {
            return Err(MeshForwardError::Malformed {
                field: "cancellation_origin",
                detail: "origin guard requires a cancellation envelope".to_owned(),
            });
        }
        let snapshot = self.trusted_peer(&envelope.origin_node)?;
        self.finish_inbound_admission(envelope, &snapshot)?;
        Ok(MeshCancellationOrigin {
            snapshot,
            request_signing_bytes: envelope.signing_bytes(),
            router_directory: Arc::clone(&self.directory),
        })
    }

    /// Recheck the exact signed request after asynchronous capability verification.
    ///
    /// # Errors
    /// Rejects a different request or router, expiry, invalid signatures and any
    /// removal or key/endpoint change in the original origin's continuous authority.
    pub fn check_cancellation_origin(
        &self,
        origin: &MeshCancellationOrigin,
        envelope: &MeshForwardEnvelope,
    ) -> Result<(), MeshForwardError> {
        if !Arc::ptr_eq(&self.directory, &origin.router_directory)
            || origin.request_signing_bytes != envelope.signing_bytes()
        {
            return Err(MeshForwardError::Malformed {
                field: "cancellation_origin",
                detail: "cancellation guard does not bind this request and router".to_owned(),
            });
        }
        self.finish_inbound_admission(envelope, &origin.snapshot)
    }

    /// This node's id.
    #[must_use]
    pub fn local_node(&self) -> &TailscaleNodeId {
        self.directory.local_node()
    }

    /// Public key used by this member to sign its inventory advertisements.
    pub fn local_inventory_verifying_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Current routing snapshot, or an empty peer view while signed membership
    /// is unavailable. Existing snapshots never mutate or extend authority.
    /// Admission and forwarding independently check current membership, so
    /// retaining an old snapshot cannot authorize a removed peer.
    #[must_use]
    pub fn directory(&self) -> Arc<MeshPeerDirectory> {
        self.trusted_directory()
            .unwrap_or_else(|_| Arc::clone(&self.empty_directory))
    }

    /// Capture a continuously authorized peer for an exact-root state transfer.
    ///
    /// # Errors
    /// Refuses unknown or revoked peers, expired membership and remote plaintext
    /// endpoints. DNS names that happen to resolve to loopback are not exempt.
    pub fn state_transfer_peer(
        &self,
        node_id: &TailscaleNodeId,
    ) -> Result<MeshStateTransferPeer, MeshForwardError> {
        let snapshot = self.trusted_peer(node_id)?;
        let peer = snapshot
            .directory()
            .peer(node_id)
            .ok_or_else(|| MeshForwardError::UnknownPeer(node_id.as_str().to_owned()))?;
        require_confidential_endpoint(&peer.endpoint)?;
        self.ensure_current_peer(&snapshot)?;
        Ok(MeshStateTransferPeer {
            node_id: node_id.clone(),
            snapshot,
        })
    }

    /// Bind an already admitted export envelope to the peer continuity guard.
    ///
    /// Call only after `accept_inbound_async` has consumed the envelope nonce.
    ///
    /// # Errors
    /// Refuses a rotated key, expired envelope, untrusted peer or unsafe endpoint.
    pub fn state_transfer_origin(
        &self,
        envelope: &MeshForwardEnvelope,
    ) -> Result<MeshStateTransferPeer, MeshForwardError> {
        let peer = self.state_transfer_peer(&envelope.origin_node)?;
        envelope.verify(
            peer.snapshot.directory(),
            unix_now_ms(),
            DEFAULT_MESH_FORWARD_MAX_SKEW_MS,
        )?;
        self.check_state_transfer_peer(&peer)?;
        Ok(peer)
    }

    /// Recheck the original peer immediately before disclosing or adopting state.
    ///
    /// # Errors
    /// Key/endpoint rotation, removal and re-addition, or membership expiry revoke
    /// this guard. Unrelated peer changes and continuous renewal do not.
    pub fn check_state_transfer_peer(
        &self,
        peer: &MeshStateTransferPeer,
    ) -> Result<(), MeshForwardError> {
        self.ensure_current_peer(&peer.snapshot)
    }

    /// Export through the same authenticated peer captured before pull admission.
    ///
    /// # Errors
    /// Returns a bounded transport failure without retrying another donor.
    pub async fn forward_connector_state_export(
        &self,
        peer: &MeshStateTransferPeer,
        request_json: String,
    ) -> Result<MeshForwardReply, MeshForwardFailure> {
        self.forward_to_snapshot(
            &peer.node_id,
            MeshForwardBody::ConnectorStateExport { request_json },
            &peer.snapshot,
        )
        .await
    }

    /// Discover a state root without changing the selected donor incarnation.
    /// The donor still requires its own independent, expiring follow grant.
    ///
    /// # Errors
    /// Rejects changed peer authority, non-confidential transport, or an
    /// unauthenticated reply. This method never retries or selects another peer.
    pub async fn forward_connector_state_discover(
        &self,
        peer: &MeshStateTransferPeer,
        request_json: String,
    ) -> Result<MeshForwardReply, MeshForwardFailure> {
        self.forward_to_snapshot(
            &peer.node_id,
            MeshForwardBody::ConnectorStateDiscover { request_json },
            &peer.snapshot,
        )
        .await
    }

    /// Sign this node's advertisement, withdrawing inventory after membership expires.
    #[must_use]
    pub fn sign_advertisement(
        &self,
        connectors: Vec<AdvertisedConnector>,
    ) -> MeshPeerAdvertisement {
        let connectors = if self.ensure_membership_valid().is_ok() {
            connectors
        } else {
            Vec::new()
        };
        MeshPeerAdvertisement::sign(
            &self.signing_key,
            self.local_node().clone(),
            unix_now_ms(),
            connectors,
        )
    }

    /// Verify an inbound envelope and consume its nonce before dispatch.
    ///
    /// Persistent routers commit and sync the nonce before returning success.
    /// This synchronous API can block on disk I/O; async request handlers must
    /// use [`Self::accept_inbound_async`] to keep disk waits off their executor.
    /// The clock is sampled under the lock so concurrent callers cannot create
    /// apparent clock rollback by reaching admission in a different order.
    ///
    /// # Errors
    ///
    /// Returns the verification, replay, or persistent-admission error. Poisoned
    /// state fails closed rather than risking another dispatch of a consumed nonce.
    pub fn accept_inbound(&self, envelope: &MeshForwardEnvelope) -> Result<(), MeshForwardError> {
        self.ensure_membership_valid()?;
        if let Some(replay) = &self.durable_replay {
            let mut replay = replay
                .lock()
                .map_err(|_| replay_unavailable("state_poisoned"))?;
            let snapshot = self.trusted_peer(&envelope.origin_node)?;
            replay.accept(envelope, snapshot.directory(), unix_now_ms())?;
            return self.finish_inbound_admission(envelope, &snapshot);
        }
        let mut replay = self
            .replay_guard
            .lock()
            .map_err(|_| replay_unavailable("state_poisoned"))?;
        let now_ms = unix_now_ms();
        let snapshot = self.trusted_peer(&envelope.origin_node)?;
        envelope.verify(
            snapshot.directory(),
            now_ms,
            DEFAULT_MESH_FORWARD_MAX_SKEW_MS,
        )?;
        replay.check_and_record(envelope, now_ms)?;
        self.finish_inbound_admission(envelope, &snapshot)
    }

    /// Authenticate and durably admit a forward without blocking on journal I/O.
    ///
    /// Only an opaque verified nonce identity enters the bounded worker queue;
    /// request bodies and credentials stay with the awaiting handler. A full
    /// queue fails immediately, and freshness is rechecked after all waits.
    /// Cancellation may consume a nonce without dispatching its operation. It
    /// never reverses an admission or permits another execution of that nonce.
    ///
    /// # Errors
    ///
    /// Returns authentication, freshness, replay, or admission-unavailable errors.
    /// Success is returned only after the journal has committed and synced.
    pub async fn accept_inbound_async(
        &self,
        envelope: &MeshForwardEnvelope,
    ) -> Result<(), MeshForwardError> {
        self.ensure_membership_valid()?;
        if let Some(worker) = &self.inbound_worker {
            let snapshot = self.trusted_peer(&envelope.origin_node)?;
            let identity = VerifiedMeshReplayNonce::verify(
                envelope,
                snapshot.directory(),
                unix_now_ms(),
                DEFAULT_MESH_FORWARD_MAX_SKEW_MS,
            )?;
            worker.check(identity).await?;
            // A queue wait or durable sync may cross expiry or a key rotation.
            // Consuming a nonce without dispatch is safe; undoing it is not.
            return self.finish_inbound_admission(envelope, &snapshot);
        }
        if self.durable_replay.is_some() {
            // An internal wiring failure must not silently fall back to blocking
            // storage I/O or to the process-local replay guard.
            return Err(replay_unavailable("worker_not_configured"));
        }
        self.accept_inbound(envelope)
    }

    /// Admit an invoke while retaining its original peer authority for dispatch.
    ///
    /// Capture precedes replay admission: reacquiring a peer after the journal
    /// wait could authorize a different incarnation with the same node and key.
    /// The existing replay path still owns nonce consumption, including uncertain
    /// or cancelled admission. This method never reverses or retries that work.
    /// Envelope freshness is an admission check; the invocation's inherited
    /// execution deadline continues to govern its later runtime waits.
    ///
    /// # Errors
    /// Refuses non-invoke envelopes, unauthenticated or replayed requests, and
    /// changes to the captured origin before durable admission completes.
    pub async fn accept_inbound_invoke_async(
        self: &Arc<Self>,
        envelope: &MeshForwardEnvelope,
    ) -> Result<MeshInvokeOrigin, MeshForwardError> {
        if !matches!(
            &envelope.body,
            MeshForwardBody::Invoke { .. } | MeshForwardBody::InvokeGuarded { .. }
        ) {
            return Err(MeshForwardError::Malformed {
                field: "invoke_origin",
                detail: "invoke origin authority requires an invocation envelope".to_owned(),
            });
        }
        let snapshot = self.trusted_peer(&envelope.origin_node)?;
        envelope.verify(
            snapshot.directory(),
            unix_now_ms(),
            DEFAULT_MESH_FORWARD_MAX_SKEW_MS,
        )?;
        self.ensure_current_peer(&snapshot)?;
        self.accept_inbound_async(envelope).await?;
        self.ensure_current_peer(&snapshot)?;
        Ok(MeshInvokeOrigin {
            router: Arc::clone(self),
            snapshot: Arc::new(snapshot),
        })
    }

    /// Sign the reply to an accepted inbound envelope.
    #[must_use]
    pub fn sign_reply(
        &self,
        envelope: &MeshForwardEnvelope,
        status: u16,
        body_json: String,
    ) -> MeshForwardReply {
        MeshForwardReply::sign(
            &self.signing_key,
            self.local_node().clone(),
            envelope,
            status,
            body_json,
        )
    }

    /// Forward `body` to `target` and return its verified reply.
    ///
    /// Shared admission reserves a router slot, a peer slot, and the exact
    /// serialized request length before network I/O. Reservations remain held
    /// through reply verification and are released on completion or cancellation.
    ///
    /// # Errors
    ///
    /// Returns a [`MeshForwardFailure`] classifying whether the request may
    /// have executed on the peer. Admission refusals are never delivered.
    pub async fn forward(
        &self,
        target: &TailscaleNodeId,
        body: MeshForwardBody,
    ) -> Result<MeshForwardReply, MeshForwardFailure> {
        let peer_label = target.as_str().to_owned();
        let snapshot =
            self.trusted_peer(target)
                .map_err(|error| MeshForwardFailure::NotDelivered {
                    peer: peer_label.clone(),
                    detail: error.to_string(),
                })?;
        self.forward_to_snapshot(target, body, &snapshot).await
    }

    async fn forward_to_snapshot(
        &self,
        target: &TailscaleNodeId,
        body: MeshForwardBody,
        snapshot: &PeerSnapshot,
    ) -> Result<MeshForwardReply, MeshForwardFailure> {
        let peer_label = target.as_str().to_owned();
        self.ensure_current_peer(snapshot)
            .map_err(|error| MeshForwardFailure::NotDelivered {
                peer: peer_label.clone(),
                detail: error.to_string(),
            })?;
        let Some(peer) = snapshot.directory().peer(target) else {
            return Err(MeshForwardFailure::NotDelivered {
                peer: peer_label,
                detail: "peer is not in the local mesh directory".to_owned(),
            });
        };
        // Signatures authenticate the sender and bytes; they do not hide
        // capability tokens, caller inputs, cancellation authority or results.
        // Keep this match exhaustive so new methods must choose their transport
        // policy explicitly before signing, reserving resources or sending.
        match &body {
            MeshForwardBody::Invoke { .. }
            | MeshForwardBody::InvokeGuarded { .. }
            | MeshForwardBody::Cancel { .. }
            | MeshForwardBody::Preflight { .. }
            | MeshForwardBody::PreflightGuarded { .. }
            | MeshForwardBody::Simulate { .. }
            | MeshForwardBody::ConnectorStateExport { .. }
            | MeshForwardBody::ConnectorStateDiscover { .. }
            | MeshForwardBody::PolicyBundleStatus { .. }
            | MeshForwardBody::StreamOpen { .. }
            | MeshForwardBody::StreamPoll { .. }
            | MeshForwardBody::StreamAck { .. }
            | MeshForwardBody::StreamClose { .. } => {
                require_confidential_endpoint(&peer.endpoint).map_err(|error| {
                    MeshForwardFailure::NotDelivered {
                        peer: peer_label.clone(),
                        detail: error.to_string(),
                    }
                })?;
            }
            MeshForwardBody::Introspect { .. }
            | MeshForwardBody::Inventory { .. }
            | MeshForwardBody::Status { .. }
            | MeshForwardBody::SelfCheck { .. } => {}
        }
        let envelope = MeshForwardEnvelope::sign(
            &self.signing_key,
            self.local_node().clone(),
            target.clone(),
            unix_now_ms(),
            body,
        )
        .map_err(|error| MeshForwardFailure::NotDelivered {
            peer: peer_label.clone(),
            detail: error.to_string(),
        })?;
        let payload =
            serde_json::to_vec(&envelope).map_err(|error| MeshForwardFailure::NotDelivered {
                peer: peer_label.clone(),
                detail: format!("envelope serialization failed: {error}"),
            })?;
        // Keep cancellation and consumer progress independent from invocations
        // and subscription opens, which can be waiting for those very controls.
        // Poll pressure cannot consume acknowledgement/close capacity either.
        // Every lane preserves the same peer authentication, replay rules and
        // pre-send reply reservation; none introduces a waiter queue.
        let control = match &envelope.body {
            MeshForwardBody::Cancel { .. } => &self.cancellations,
            MeshForwardBody::StreamPoll { .. } => &self.stream_polls,
            MeshForwardBody::StreamAck { .. } | MeshForwardBody::StreamClose { .. } => {
                &self.stream_settlements
            }
            _ => &self.forwards,
        };
        control
            .execute(&peer_label, payload.len(), || {
                self.forward_transport(peer, payload, &envelope, snapshot)
            })
            .await
    }

    async fn forward_transport(
        &self,
        peer: &MeshPeer,
        payload: Vec<u8>,
        envelope: &MeshForwardEnvelope,
        snapshot: &PeerSnapshot,
    ) -> Result<MeshForwardReply, MeshForwardFailure> {
        let peer_label = peer.node_id.as_str().to_owned();
        let started = Instant::now();
        let budget = if matches!(&envelope.body, MeshForwardBody::Cancel { .. }) {
            CANCELLATION_FORWARD_TIMEOUT
        } else {
            self.forward_timeout
        };
        forward_while_authorized(
            &peer_label,
            budget,
            || started.elapsed(),
            self.forward_request(peer, payload, envelope, snapshot),
            || self.peer_transport_ready(snapshot),
            fcp_async_core::time::sleep,
        )
        .await
    }

    async fn forward_request(
        &self,
        peer: &MeshPeer,
        payload: Vec<u8>,
        envelope: &MeshForwardEnvelope,
        snapshot: &PeerSnapshot,
    ) -> Result<MeshForwardReply, MeshForwardFailure> {
        let peer_label = peer.node_id.as_str().to_owned();
        let url = format!("{}{MESH_FORWARD_ROUTE}", peer.endpoint);
        let request = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload);
        let request = if matches!(&envelope.body, MeshForwardBody::Cancel { .. }) {
            request.timeout(CANCELLATION_FORWARD_TIMEOUT)
        } else {
            request
        };
        let response = request
            .send()
            .await
            .map_err(|error| classify_send_error(&peer_label, &error))?;
        let status = response.status();
        if !status.is_success() {
            // HTTP status is not signed execution evidence. Even a 401/409/503
            // can come from an intermediary after the peer accepted the call.
            // Do not read or expose the untrusted body, and never fan out.
            return Err(MeshForwardFailure::Rejected {
                peer: peer_label,
                status: status.as_u16(),
                detail: "no authenticated proof of non-execution; failover refused".to_owned(),
            });
        }
        let bytes = read_bounded(response, MAX_REPLY_BYTES)
            .await
            .map_err(|detail| MeshForwardFailure::OutcomeUnknown {
                peer: peer_label.clone(),
                detail,
            })?;
        let reply: MeshForwardReply =
            serde_json::from_slice(&bytes).map_err(|error| MeshForwardFailure::InvalidReply {
                peer: peer_label.clone(),
                error: MeshForwardError::Malformed {
                    field: "reply",
                    detail: error.to_string(),
                },
            })?;
        reply
            .verify_for(envelope, snapshot.directory())
            .map_err(|error| MeshForwardFailure::InvalidReply {
                peer: peer_label.clone(),
                error,
            })?;
        // The outer poll guard checks current authority after this verification,
        // including for a ready response that never yielded to its watchdog.
        Ok(reply)
    }

    /// Fresh, verified advertisements from reachable peers, in node-id order.
    ///
    /// Concurrent callers share one refresh. Discovery permits at most 16
    /// simultaneous peer fetches and has a five-second total deadline,
    /// including time waiting for another refresh. A deadline returns the
    /// completed, still-fresh inventories only; it never invents availability.
    pub async fn peer_advertisements(&self) -> Vec<MeshPeerAdvertisement> {
        let Ok(snapshot) = self.trusted_directory() else {
            self.advertisements.invalidate();
            return Vec::new();
        };
        let advertisements = self
            .advertisements
            .collect(&snapshot, |peer| async move {
                self.fetch_advertisement(&peer.endpoint).await
            })
            .await;
        if self.ensure_current_directory(&snapshot).is_err() {
            self.advertisements.invalidate();
            return Vec::new();
        }
        advertisements
    }

    /// Drop cached advertisements and fence pre-invalidation fetches.
    pub fn invalidate_advertisements(&self) {
        self.advertisements.invalidate();
    }

    async fn fetch_advertisement(&self, endpoint: &str) -> Result<MeshPeerAdvertisement, String> {
        self.ensure_membership_valid()
            .map_err(|error| error.to_string())?;
        let url = format!("{endpoint}{MESH_ADVERTISEMENT_ROUTE}");
        let response = self
            .client
            .get(&url)
            .timeout(ADVERTISEMENT_FETCH_TIMEOUT)
            .send()
            .await
            .map_err(|error| format!("advertisement fetch failed: {}", redact_reqwest(&error)))?;
        if !response.status().is_success() {
            return Err(format!(
                "advertisement fetch returned HTTP {}",
                response.status()
            ));
        }
        let bytes = read_bounded(response, MAX_REPLY_BYTES).await?;
        self.ensure_membership_valid()
            .map_err(|error| error.to_string())?;
        // The discovery cache authenticates the result against the requested
        // node and directory before accepting it, including signed freshness.
        serde_json::from_slice(&bytes)
            .map_err(|error| format!("advertisement is not valid JSON: {error}"))
    }
}

/// Own exactly one transport through authority pauses and watchdog ticks.
/// `Ok(false)` means publication is in progress, not that its old peer is
/// revoked. Do not poll the transport or release even a ready result until the
/// publication completes. Neither a pause nor a tick renews the original budget.
/// A failure after the first transport poll is always ambiguous, even if the
/// transport happened to be connecting or just returned an ordinary error.
async fn forward_while_authorized<F, T, A, N, W, Tick>(
    peer: &str,
    budget: Duration,
    elapsed: N,
    transport: F,
    authorize: A,
    mut next_tick: W,
) -> Result<T, MeshForwardFailure>
where
    F: Future<Output = Result<T, MeshForwardFailure>>,
    A: Fn() -> Result<bool, MeshForwardError>,
    N: Fn() -> Duration,
    W: FnMut(Duration) -> Tick,
    Tick: Future<Output = ()>,
{
    let mut transport = pin!(transport);
    let mut polled = false;
    let mut completed = None;
    let guarded = poll_fn(|cx| {
        let stopped = |polled: bool, detail: &str| {
            if polled {
                MeshForwardFailure::OutcomeUnknown {
                    peer: peer.to_owned(),
                    detail: detail.to_owned(),
                }
            } else {
                MeshForwardFailure::NotDelivered {
                    peer: peer.to_owned(),
                    detail: detail.to_owned(),
                }
            }
        };
        if elapsed() >= budget {
            return Poll::Ready(Err(stopped(polled, "mesh forwarding deadline elapsed")));
        }
        match authorize() {
            Ok(true) => {}
            Ok(false) => return Poll::Pending,
            Err(_) => {
                return Poll::Ready(Err(stopped(
                    polled,
                    "mesh peer authority is no longer available for this request",
                )));
            }
        }
        if completed.is_none() {
            polled = true;
            if let Poll::Ready(result) = transport.as_mut().poll(cx) {
                completed = Some(result);
            }
        }
        // Ready or never-waking futures can change authority or consume their
        // whole budget inside one poll. Check both before accepting any outcome.
        if elapsed() >= budget {
            return Poll::Ready(Err(stopped(polled, "mesh forwarding deadline elapsed")));
        }
        match authorize() {
            Ok(true) => completed.take().map_or(Poll::Pending, Poll::Ready),
            Ok(false) => Poll::Pending,
            Err(_) => Poll::Ready(Err(stopped(
                polled,
                "mesh peer authority is no longer available for this request",
            ))),
        }
    });
    let mut guarded = pin!(guarded);
    loop {
        let delay = FORWARD_AUTHORITY_RECHECK_INTERVAL.min(budget.saturating_sub(elapsed()));
        let tick = pin!(next_tick(delay));
        // Poll the guarded request first so an already exhausted deadline or
        // newly withdrawn authority cannot be starved by an immediately ready tick.
        match futures_util::future::select(guarded.as_mut(), tick).await {
            futures_util::future::Either::Left((result, _)) => return result,
            futures_util::future::Either::Right(_) => {}
        }
    }
}

#[cfg(test)]
mod authority_watch_tests {
    use std::cell::Cell;
    use std::future::{pending, ready};
    use std::task::{Context, Waker};

    use super::*;

    struct MarkDropped<'a>(&'a Cell<bool>);

    impl Drop for MarkDropped<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    fn revoked() -> MeshForwardError {
        MeshForwardError::Malformed {
            field: "peer_directory",
            detail: "fixture authority withdrawn".to_owned(),
        }
    }

    #[test]
    fn withdrawn_authority_never_polls_an_undispatched_transport() {
        let polls = Cell::new(0);
        let dropped = Cell::new(false);
        let custody = MarkDropped(&dropped);
        let transport = async {
            let _custody = custody;
            polls.set(polls.get() + 1);
            Ok::<_, MeshForwardFailure>(42)
        };
        let mut guarded = Box::pin(forward_while_authorized(
            "peer",
            Duration::from_secs(1),
            || Duration::ZERO,
            transport,
            || Err(revoked()),
            |_| pending(),
        ));
        let Poll::Ready(Err(error)) = guarded
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("revocation must finish without transport progress");
        };
        assert!(error.safe_to_retry());
        assert_eq!(polls.get(), 0);
        drop(guarded);
        assert!(dropped.get());
    }

    #[test]
    fn authority_changed_inside_ready_or_pending_poll_is_ambiguous() {
        for ready_result in [false, true] {
            let current = Cell::new(true);
            let polls = Cell::new(0);
            let transport = poll_fn(|_| {
                polls.set(polls.get() + 1);
                current.set(false);
                if ready_result {
                    Poll::Ready(Ok(42))
                } else {
                    Poll::Pending
                }
            });
            let mut guarded = Box::pin(forward_while_authorized(
                "peer",
                Duration::from_secs(1),
                || Duration::ZERO,
                transport,
                || {
                    if current.get() {
                        Ok(true)
                    } else {
                        Err(revoked())
                    }
                },
                |_| pending(),
            ));
            let Poll::Ready(Err(error)) = guarded
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("post-poll revocation must not depend on a timer wake");
            };
            assert!(matches!(error, MeshForwardFailure::OutcomeUnknown { .. }));
            assert!(!error.safe_to_retry());
            assert_eq!(polls.get(), 1);
        }
    }

    #[test]
    fn revocation_on_a_network_wake_prevents_another_transport_poll() {
        let current = Cell::new(true);
        let polls = Cell::new(0);
        let dropped = Cell::new(false);
        let custody = MarkDropped(&dropped);
        let transport = async {
            let _custody = custody;
            poll_fn(|_| {
                polls.set(polls.get() + 1);
                Poll::<Result<u8, MeshForwardFailure>>::Pending
            })
            .await
        };
        let mut guarded = Box::pin(forward_while_authorized(
            "peer",
            Duration::from_secs(1),
            || Duration::ZERO,
            transport,
            || {
                if current.get() {
                    Ok(true)
                } else {
                    Err(revoked())
                }
            },
            |_| pending(),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(guarded.as_mut().poll(&mut cx).is_pending());
        current.set(false);
        let Poll::Ready(Err(error)) = guarded.as_mut().poll(&mut cx) else {
            panic!("a transport wake must observe withdrawn authority first");
        };
        assert!(matches!(error, MeshForwardFailure::OutcomeUnknown { .. }));
        assert_eq!(polls.get(), 1);
        drop(guarded);
        assert!(dropped.get());
    }

    #[test]
    fn watchdog_abandons_a_never_waking_transport_without_restarting_it() {
        let current = Cell::new(true);
        let polls = Cell::new(0);
        let ticks = Cell::new(0);
        let transport = poll_fn(|_| {
            polls.set(polls.get() + 1);
            Poll::<Result<u8, MeshForwardFailure>>::Pending
        });
        let mut guarded = Box::pin(forward_while_authorized(
            "peer",
            Duration::from_secs(1),
            || Duration::ZERO,
            transport,
            || {
                if current.get() {
                    Ok(true)
                } else {
                    Err(revoked())
                }
            },
            |delay| {
                assert!(delay <= FORWARD_AUTHORITY_RECHECK_INTERVAL);
                poll_fn(|_| {
                    ticks.set(ticks.get() + 1);
                    current.set(false);
                    Poll::Ready(())
                })
            },
        ));
        let Poll::Ready(Err(error)) = guarded
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("watchdog must recheck a transport that never wakes");
        };
        assert!(matches!(error, MeshForwardFailure::OutcomeUnknown { .. }));
        assert_eq!(polls.get(), 1);
        assert_eq!(ticks.get(), 1);
    }

    #[test]
    fn publication_pauses_pre_send_work_and_ready_results_without_repolling() {
        for initially_ready in [false, true] {
            let current = Cell::new(initially_ready);
            let polls = Cell::new(0);
            let ticks = Cell::new(0);
            let transport = poll_fn(|_| {
                polls.set(polls.get() + 1);
                assert_eq!(
                    polls.get(),
                    1,
                    "completed transports must never be polled twice"
                );
                current.set(false);
                Poll::Ready(Ok(42))
            });
            let mut guarded = Box::pin(forward_while_authorized(
                "peer",
                Duration::from_secs(1),
                || Duration::ZERO,
                transport,
                || Ok(current.get()),
                |_| {
                    poll_fn(|_| {
                        ticks.set(ticks.get() + 1);
                        if ticks.get() == 1 && !initially_ready {
                            assert_eq!(polls.get(), 0, "publication must hold pre-send admission");
                        } else {
                            assert_eq!(polls.get(), 1, "ready result waits for publication");
                        }
                        current.set(true);
                        Poll::Ready(())
                    })
                },
            ));
            assert_eq!(
                guarded
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Ok(42)),
            );
            assert_eq!(polls.get(), 1);
            assert_eq!(ticks.get(), if initially_ready { 1 } else { 2 });
        }
    }

    #[test]
    fn publication_that_revokes_a_completed_result_never_releases_it() {
        let phase = Cell::new(0);
        let polls = Cell::new(0);
        let mut guarded = Box::pin(forward_while_authorized(
            "peer",
            Duration::from_secs(1),
            || Duration::ZERO,
            poll_fn(|_| {
                polls.set(polls.get() + 1);
                phase.set(1);
                Poll::Ready(Ok(42))
            }),
            || match phase.get() {
                0 => Ok(true),
                1 => Ok(false),
                _ => Err(revoked()),
            },
            |_| {
                poll_fn(|_| {
                    phase.set(2);
                    Poll::Ready(())
                })
            },
        ));
        let Poll::Ready(Err(error)) = guarded
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("revoked completed response must be withheld");
        };
        assert!(matches!(error, MeshForwardFailure::OutcomeUnknown { .. }));
        assert_eq!(polls.get(), 1);
    }

    #[test]
    fn publication_wait_and_ready_work_share_the_original_deadline() {
        for starts_transport in [false, true] {
            let elapsed_ms = Cell::new(0);
            let polls = Cell::new(0);
            let transport = poll_fn(|_| {
                polls.set(polls.get() + 1);
                elapsed_ms.set(10);
                Poll::Ready(Ok(42))
            });
            let mut guarded = Box::pin(forward_while_authorized(
                "peer",
                Duration::from_millis(10),
                || Duration::from_millis(elapsed_ms.get()),
                transport,
                || Ok(starts_transport),
                |delay| {
                    assert!(delay <= Duration::from_millis(10));
                    poll_fn(|_| {
                        elapsed_ms.set(elapsed_ms.get() + 5);
                        Poll::Ready(())
                    })
                },
            ));
            let Poll::Ready(Err(error)) = guarded
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("publication cannot renew an exhausted deadline");
            };
            assert_eq!(error.safe_to_retry(), !starts_transport);
            assert_eq!(polls.get(), usize::from(starts_transport));
            assert_eq!(elapsed_ms.get(), 10);
        }
        let polls = Cell::new(0);
        let mut guarded = Box::pin(forward_while_authorized(
            "peer",
            Duration::ZERO,
            || Duration::ZERO,
            async {
                polls.set(1);
                Ok(42)
            },
            || Ok(true),
            |_| ready(()),
        ));
        let Poll::Ready(Err(error)) = guarded
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("a ready timer must not starve an already expired request");
        };
        assert!(error.safe_to_retry());
        assert_eq!(polls.get(), 0);
    }

    #[test]
    fn current_authority_preserves_transport_outcomes_and_watcher_is_send() {
        for error in [
            MeshForwardFailure::NotDelivered {
                peer: "peer".to_owned(),
                detail: "connection refused".to_owned(),
            },
            MeshForwardFailure::OutcomeUnknown {
                peer: "peer".to_owned(),
                detail: "response lost".to_owned(),
            },
        ] {
            let mut guarded = Box::pin(forward_while_authorized(
                "peer",
                Duration::from_secs(1),
                || Duration::ZERO,
                ready(Err::<u8, _>(error.clone())),
                || Ok(true),
                |_| pending(),
            ));
            assert_eq!(
                guarded
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(error)),
            );
        }
        fn assert_send(_: impl Future + Send) {}
        assert_send(forward_while_authorized(
            "peer",
            Duration::from_secs(1),
            || Duration::ZERO,
            ready(Ok(42)),
            || Ok(true),
            |_| pending(),
        ));
    }
}

fn redact_reqwest(error: &reqwest::Error) -> String {
    // reqwest errors embed the full URL; peers are operator-configured so the
    // URL is not secret, but strip it so logs key on the peer id instead.
    let text = error.to_string();
    match error.url() {
        Some(url) => text.replace(url.as_str(), "<peer>"),
        None => text,
    }
}

fn classify_send_error(peer: &str, error: &reqwest::Error) -> MeshForwardFailure {
    let detail = redact_reqwest(error);
    // is_request() includes failures while waiting for response headers after
    // the entire request was delivered. Only pre-send failures are retryable.
    if error.is_connect() || error.is_builder() {
        MeshForwardFailure::NotDelivered {
            peer: peer.to_owned(),
            detail,
        }
    } else {
        MeshForwardFailure::OutcomeUnknown {
            peer: peer.to_owned(),
            detail,
        }
    }
}

async fn read_bounded(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, String> {
    if let Some(length) = response.content_length()
        && usize::try_from(length).unwrap_or(usize::MAX) > limit
    {
        return Err(format!(
            "mesh reply of {length} bytes exceeds limit {limit}"
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| format!("mesh reply body read failed: {}", redact_reqwest(&error)))?
    {
        if body.len() + chunk.len() > limit {
            return Err(format!("mesh reply exceeds limit {limit} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_transfer_requires_https_or_literal_loopback() {
        for endpoint in [
            "https://node-b.example:443",
            "https://100.64.0.2:8443",
            "http://127.0.0.1:8765",
            "http://[::1]:8765",
        ] {
            require_confidential_endpoint(endpoint).unwrap();
        }
        for endpoint in [
            "http://100.64.0.2:8765",
            "http://0.0.0.0:8765",
            "http://[::]:8765",
            "http://localhost:8765",
            "http://127.0.0.1.example:8765",
            "http://node-b.example:8765",
            "file:///tmp/state",
        ] {
            assert!(
                require_confidential_endpoint(endpoint).is_err(),
                "{endpoint}"
            );
        }
    }

    #[test]
    fn invoke_origin_requires_authenticated_invoke_and_consumes_nonce_once() {
        let local_key = Ed25519SigningKey::generate();
        let peer_key = Ed25519SigningKey::generate();
        let router = Arc::new(
            MeshRouter::new(MeshRoutingSettings {
                node_id: TailscaleNodeId::new("node-a"),
                signing_key: local_key,
                peers_json: peers_json(&[("node-b", &peer_key)]),
                forward_timeout: Duration::from_secs(5),
            })
            .unwrap(),
        );
        for origin_attempt_id in [None, Some(7)] {
            for body in [
                MeshForwardBody::Invoke {
                    request_json: "{}".to_owned(),
                    asserted_principal: None,
                    origin_attempt_id,
                },
                MeshForwardBody::InvokeGuarded {
                    request_json: r#"{"tags":{"fcp.host.max_safety_tier":"safe"}}"#.to_owned(),
                    asserted_principal: Some("agent:test".to_owned()),
                    origin_attempt_id,
                },
            ] {
                let envelope = MeshForwardEnvelope::sign(
                    &peer_key,
                    TailscaleNodeId::new("node-b"),
                    TailscaleNodeId::new("node-a"),
                    unix_now_ms(),
                    body,
                )
                .unwrap();
                let mut forged = envelope.clone();
                forged.signature = "00".repeat(64);
                assert!(
                    fcp_async_core::runtime::block_on_sync(
                        router.accept_inbound_invoke_async(&forged),
                    )
                    .unwrap()
                    .is_err()
                );
                let origin = fcp_async_core::runtime::block_on_sync(
                    router.accept_inbound_invoke_async(&envelope),
                )
                .unwrap()
                .expect("failed authentication cannot consume the valid envelope's nonce");
                origin.require_current().unwrap();
                assert!(origin.clone().is_current_for_dispatch());
                assert!(matches!(
                    fcp_async_core::runtime::block_on_sync(
                        router.accept_inbound_invoke_async(&envelope),
                    )
                    .unwrap(),
                    Err(MeshForwardError::Replayed { .. })
                ));
            }
        }
        let read = MeshForwardEnvelope::sign(
            &peer_key,
            TailscaleNodeId::new("node-b"),
            TailscaleNodeId::new("node-a"),
            unix_now_ms(),
            MeshForwardBody::Introspect {
                connector_id: "fcp.test:utility:1.0.0".to_owned(),
            },
        )
        .unwrap();
        assert!(matches!(
            fcp_async_core::runtime::block_on_sync(router.accept_inbound_invoke_async(&read))
                .unwrap(),
            Err(MeshForwardError::Malformed {
                field: "invoke_origin",
                ..
            })
        ));
        router.accept_inbound(&read).unwrap();
    }

    #[test]
    fn cancellation_origin_guard_binds_exact_request_and_router_authority() {
        let local_key = Ed25519SigningKey::generate();
        let peer_key = Ed25519SigningKey::generate();
        let settings = || MeshRoutingSettings {
            node_id: TailscaleNodeId::new("node-a"),
            signing_key: local_key.clone(),
            peers_json: peers_json(&[("node-b", &peer_key)]),
            forward_timeout: Duration::from_secs(5),
        };
        let router = MeshRouter::new(settings()).unwrap();
        let other_router = MeshRouter::new(settings()).unwrap();
        let envelope = MeshForwardEnvelope::sign(
            &peer_key,
            TailscaleNodeId::new("node-b"),
            TailscaleNodeId::new("node-a"),
            unix_now_ms(),
            MeshForwardBody::Cancel {
                request_json: "{}".to_owned(),
                origin_attempt_id: 7,
            },
        )
        .unwrap();
        router.accept_inbound(&envelope).unwrap();
        let guard = router.cancellation_origin(&envelope).unwrap();
        router.check_cancellation_origin(&guard, &envelope).unwrap();
        assert!(
            other_router
                .check_cancellation_origin(&guard, &envelope)
                .is_err()
        );
        let different_request = MeshForwardEnvelope::sign(
            &peer_key,
            TailscaleNodeId::new("node-b"),
            TailscaleNodeId::new("node-a"),
            unix_now_ms(),
            MeshForwardBody::Cancel {
                request_json: "{}".to_owned(),
                origin_attempt_id: 8,
            },
        )
        .unwrap();
        assert!(
            router
                .check_cancellation_origin(&guard, &different_request)
                .is_err()
        );
        let mut forged = envelope.clone();
        forged.signature = "00".repeat(64);
        assert!(router.check_cancellation_origin(&guard, &forged).is_err());
        assert!(router.cancellation_origin(&forged).is_err());
        let other_method = MeshForwardEnvelope::sign(
            &peer_key,
            TailscaleNodeId::new("node-b"),
            TailscaleNodeId::new("node-a"),
            unix_now_ms(),
            MeshForwardBody::Introspect {
                connector_id: "test".to_owned(),
            },
        )
        .unwrap();
        assert!(router.cancellation_origin(&other_method).is_err());
    }

    #[test]
    fn cancellation_keeps_bounded_capacity_under_invoke_saturation() {
        use std::future::{Future, pending};
        use std::io::{BufRead, BufReader, Read, Write};
        use std::task::{Context, Waker};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let local_key = Ed25519SigningKey::generate();
        let peer_key = Ed25519SigningKey::generate();
        let receiver_directory = MeshPeerDirectory::from_json(
            TailscaleNodeId::new("node-b"),
            &peers_json(&[("node-a", &local_key)]),
        )
        .unwrap();
        let router = MeshRouter::with_forward_limits(
            MeshRoutingSettings {
                node_id: TailscaleNodeId::new("node-a"),
                signing_key: local_key,
                peers_json: serde_json::json!([{
                    "node_id": "node-b",
                    "endpoint": endpoint,
                    "public_key_hex": hex::encode(peer_key.verifying_key().to_bytes()),
                }])
                .to_string(),
                forward_timeout: Duration::from_secs(5),
            },
            MeshForwardLimits {
                max_in_flight: 1,
                max_per_peer: 1,
                max_request_bytes: 1024,
                max_response_bytes: MAX_REPLY_BYTES,
            },
        )
        .unwrap();
        let server = std::thread::spawn(move || {
            let accept_deadline = Instant::now() + Duration::from_secs(5);
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < accept_deadline,
                            "cancel never reached peer"
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("peer accept failed: {error}"),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(socket.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.contains(MESH_FORWARD_ROUTE));
            let mut content_length = None;
            let mut header_bytes = line.len();
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                header_bytes += line.len();
                assert!(header_bytes <= 16 * 1024);
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    content_length = Some(value.trim().parse::<usize>().unwrap());
                }
            }
            let len = content_length.expect("bounded content-length request");
            assert!(len <= 128 * 1024);
            let mut payload = vec![0; len];
            reader.read_exact(&mut payload).unwrap();
            let envelope: MeshForwardEnvelope = serde_json::from_slice(&payload).unwrap();
            envelope
                .verify(
                    &receiver_directory,
                    unix_now_ms(),
                    DEFAULT_MESH_FORWARD_MAX_SKEW_MS,
                )
                .unwrap();
            assert!(matches!(
                &envelope.body,
                MeshForwardBody::Cancel {
                    origin_attempt_id: 7,
                    ..
                }
            ));
            let reply = MeshForwardReply::sign(
                &peer_key,
                TailscaleNodeId::new("node-b"),
                &envelope,
                200,
                "{\"accepted\":true}".to_owned(),
            );
            let body = serde_json::to_vec(&reply).unwrap();
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len(),
            ).unwrap();
            socket.write_all(&body).unwrap();
        });

        let mut cx = Context::from_waker(Waker::noop());
        let mut bulk = Box::pin(router.forwards.execute("node-b", 1, pending));
        assert!(bulk.as_mut().poll(&mut cx).is_pending());
        let mut first = Box::pin(router.cancellations.execute("node-b", 1, pending));
        let mut second = Box::pin(router.cancellations.execute("node-b", 1, pending));
        let mut third = Box::pin(router.cancellations.execute("node-c", 1, pending));
        let mut fourth = Box::pin(router.cancellations.execute("node-c", 1, pending));
        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert!(second.as_mut().poll(&mut cx).is_pending());
        assert!(third.as_mut().poll(&mut cx).is_pending());
        assert!(fourth.as_mut().poll(&mut cx).is_pending());
        assert_eq!(router.cancellation_usage().unwrap().in_flight, 4);
        let cancel = || MeshForwardBody::Cancel {
            request_json: "{}".to_owned(),
            origin_attempt_id: 7,
        };
        let target = TailscaleNodeId::new("node-b");
        let saturated = fcp_async_core::runtime::block_on_sync(router.forward(&target, cancel()))
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(saturated, MeshForwardFailure::NotDelivered { detail, .. }
            if detail.contains("router_in_flight_limit"))
        );
        drop(third);
        drop(fourth);
        let peer_saturated =
            fcp_async_core::runtime::block_on_sync(router.forward(&target, cancel()))
                .unwrap()
                .unwrap_err();
        assert!(
            matches!(peer_saturated, MeshForwardFailure::NotDelivered { detail, .. }
            if detail.contains("peer_in_flight_limit"))
        );
        drop(first);
        drop(second);

        let reply = fcp_async_core::runtime::block_on_sync(router.forward(&target, cancel()))
            .unwrap()
            .unwrap();
        assert_eq!(reply.body_json, "{\"accepted\":true}");
        assert_eq!(router.forward_usage().unwrap().in_flight, 1);
        assert_eq!(
            router.cancellation_usage().unwrap(),
            MeshForwardUsage::default()
        );
        let oversized = fcp_async_core::runtime::block_on_sync(router.cancellations.execute(
            "node-b",
            128 * 1024 + 1,
            pending,
        ))
        .unwrap()
        .unwrap_err();
        assert!(
            matches!(oversized, MeshForwardFailure::NotDelivered { detail, .. }
            if detail.contains("request_byte_limit"))
        );
        drop(bulk);
        assert_eq!(router.forward_usage().unwrap(), MeshForwardUsage::default());
        server.join().unwrap();
    }

    #[test]
    fn state_transfer_origin_is_bound_to_signature_and_router_authority() {
        let local_key = Ed25519SigningKey::generate();
        let peer_key = Ed25519SigningKey::generate();
        let settings = || MeshRoutingSettings {
            node_id: TailscaleNodeId::new("node-a"),
            signing_key: local_key.clone(),
            peers_json: peers_json(&[("node-b", &peer_key)]),
            forward_timeout: Duration::from_secs(5),
        };
        let router = MeshRouter::new(settings()).unwrap();
        let other_router = MeshRouter::new(settings()).unwrap();
        let envelope = MeshForwardEnvelope::sign(
            &peer_key,
            TailscaleNodeId::new("node-b"),
            TailscaleNodeId::new("node-a"),
            unix_now_ms(),
            MeshForwardBody::ConnectorStateExport {
                request_json: "{}".to_owned(),
            },
        )
        .unwrap();
        router.accept_inbound(&envelope).unwrap();
        let authorized = router.state_transfer_origin(&envelope).unwrap();
        router.check_state_transfer_peer(&authorized).unwrap();
        assert!(other_router.check_state_transfer_peer(&authorized).is_err());
        let mut altered = envelope.clone();
        altered.body = MeshForwardBody::ConnectorStateExport {
            request_json: "{\"root\":\"changed\"}".to_owned(),
        };
        assert!(router.state_transfer_origin(&altered).is_err());
        assert!(
            router
                .state_transfer_peer(&TailscaleNodeId::new("unknown"))
                .is_err()
        );
    }

    #[test]
    fn stream_poll_and_settlement_reach_peer_under_invoke_and_poll_saturation() {
        use std::future::{Future, pending};
        use std::io::{BufRead, BufReader, Read, Write};
        use std::task::{Context, Waker};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let local_key = Ed25519SigningKey::generate();
        let peer_key = Ed25519SigningKey::generate();
        let receiver_directory = MeshPeerDirectory::from_json(
            TailscaleNodeId::new("node-b"),
            &peers_json(&[("node-a", &local_key)]),
        )
        .unwrap();
        let router = MeshRouter::with_forward_limits(
            MeshRoutingSettings {
                node_id: TailscaleNodeId::new("node-a"),
                signing_key: local_key,
                peers_json: serde_json::json!([{
                    "node_id": "node-b",
                    "endpoint": endpoint,
                    "public_key_hex": hex::encode(peer_key.verifying_key().to_bytes()),
                }])
                .to_string(),
                forward_timeout: Duration::from_secs(5),
            },
            MeshForwardLimits {
                max_in_flight: 1,
                max_per_peer: 1,
                max_request_bytes: 1024,
                max_response_bytes: MAX_REPLY_BYTES,
            },
        )
        .unwrap();
        let server = std::thread::spawn(move || {
            for method in ["stream_poll", "stream_ack", "stream_close"] {
                let deadline = Instant::now() + Duration::from_secs(10);
                let mut socket = loop {
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "{method} never reached peer");
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("peer accept failed: {error}"),
                    }
                };
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(socket.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.contains(MESH_FORWARD_ROUTE));
                let mut content_length = None;
                let mut header_bytes = line.len();
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    header_bytes += line.len();
                    assert!(header_bytes <= 16 * 1024);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        content_length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let len = content_length.expect("bounded content-length request");
                assert!(len <= 128 * 1024);
                let mut payload = vec![0; len];
                reader.read_exact(&mut payload).unwrap();
                let envelope: MeshForwardEnvelope = serde_json::from_slice(&payload).unwrap();
                envelope
                    .verify(
                        &receiver_directory,
                        unix_now_ms(),
                        DEFAULT_MESH_FORWARD_MAX_SKEW_MS,
                    )
                    .unwrap();
                assert_eq!(envelope.body.method(), method);
                let reply = MeshForwardReply::sign(
                    &peer_key,
                    TailscaleNodeId::new("node-b"),
                    &envelope,
                    200,
                    "{\"accepted\":true}".to_owned(),
                );
                let body = serde_json::to_vec(&reply).unwrap();
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len(),
                )
                .unwrap();
                socket.write_all(&body).unwrap();
            }
        });

        let target = TailscaleNodeId::new("node-b");
        let mut cx = Context::from_waker(Waker::noop());
        let mut bulk = Box::pin(router.forwards.execute("node-b", 1, pending));
        assert!(bulk.as_mut().poll(&mut cx).is_pending());
        let open = MeshForwardBody::StreamOpen {
            request_json: "{}".to_owned(),
        };
        let refused = fcp_async_core::runtime::block_on_sync(router.forward(&target, open))
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(refused, MeshForwardFailure::NotDelivered { detail, .. }
            if detail.contains("router_in_flight_limit"))
        );

        let poll = || MeshForwardBody::StreamPoll {
            request_json: "{}".to_owned(),
        };
        let reply = fcp_async_core::runtime::block_on_sync(router.forward(&target, poll()))
            .unwrap()
            .unwrap();
        assert!(reply.is_success());
        let mut first_poll = Box::pin(router.stream_polls.execute("node-b", 1, pending));
        let mut second_poll = Box::pin(router.stream_polls.execute("node-b", 1, pending));
        assert!(first_poll.as_mut().poll(&mut cx).is_pending());
        assert!(second_poll.as_mut().poll(&mut cx).is_pending());
        let refused = fcp_async_core::runtime::block_on_sync(router.forward(&target, poll()))
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(refused, MeshForwardFailure::NotDelivered { detail, .. }
            if detail.contains("peer_in_flight_limit"))
        );

        let ack = || MeshForwardBody::StreamAck {
            request_json: "{}".to_owned(),
        };
        let mut first_ack = Box::pin(router.stream_settlements.execute("node-b", 1, pending));
        let mut second_ack = Box::pin(router.stream_settlements.execute("node-b", 1, pending));
        assert!(first_ack.as_mut().poll(&mut cx).is_pending());
        assert!(second_ack.as_mut().poll(&mut cx).is_pending());
        let refused = fcp_async_core::runtime::block_on_sync(router.forward(&target, ack()))
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(refused, MeshForwardFailure::NotDelivered { detail, .. }
            if detail.contains("peer_in_flight_limit"))
        );
        drop(first_ack);
        drop(second_ack);
        for body in [
            ack(),
            MeshForwardBody::StreamClose {
                request_json: "{}".to_owned(),
            },
        ] {
            let reply = fcp_async_core::runtime::block_on_sync(router.forward(&target, body))
                .unwrap()
                .unwrap();
            assert!(reply.is_success());
        }
        assert_eq!(router.forward_usage().unwrap().in_flight, 1);
        assert_eq!(router.stream_polls.snapshot().unwrap().in_flight, 2);
        assert_eq!(
            router.stream_settlements.snapshot().unwrap(),
            MeshForwardUsage::default()
        );
        assert_eq!(
            router.cancellation_usage().unwrap(),
            MeshForwardUsage::default()
        );
        drop(first_poll);
        drop(second_poll);
        drop(bulk);
        assert_eq!(
            router.stream_polls.snapshot().unwrap(),
            MeshForwardUsage::default()
        );
        assert_eq!(router.forward_usage().unwrap(), MeshForwardUsage::default());
        server.join().unwrap();
    }

    #[test]
    fn generic_forward_cannot_disclose_credentials_or_state_over_remote_http() {
        let local_key = Ed25519SigningKey::generate();
        let peer_key = Ed25519SigningKey::generate();
        let router = MeshRouter::new(MeshRoutingSettings {
            node_id: TailscaleNodeId::new("node-a"),
            signing_key: local_key,
            peers_json: serde_json::json!([{
                "node_id": "node-b",
                "endpoint": "http://100.64.0.2:8765",
                "public_key_hex": hex::encode(peer_key.verifying_key().to_bytes()),
            }])
            .to_string(),
            forward_timeout: Duration::from_secs(5),
        })
        .unwrap();
        let request_json =
            r#"{"capability_token":"must-not-leak","input":{"private":"caller data"}}"#;
        for body in [
            MeshForwardBody::Invoke {
                request_json: request_json.to_owned(),
                asserted_principal: Some("private-principal".to_owned()),
                origin_attempt_id: None,
            },
            MeshForwardBody::InvokeGuarded {
                request_json: request_json.to_owned(),
                asserted_principal: Some("private-principal".to_owned()),
                origin_attempt_id: Some(1),
            },
            MeshForwardBody::Cancel {
                request_json: request_json.to_owned(),
                origin_attempt_id: 1,
            },
            MeshForwardBody::Preflight {
                request_json: request_json.to_owned(),
                asserted_principal: Some("private-principal".to_owned()),
            },
            MeshForwardBody::PreflightGuarded {
                request_json: request_json.to_owned(),
                asserted_principal: Some("private-principal".to_owned()),
            },
            MeshForwardBody::Simulate {
                request_json: request_json.to_owned(),
                asserted_principal: Some("private-principal".to_owned()),
            },
            MeshForwardBody::ConnectorStateExport {
                request_json: request_json.to_owned(),
            },
            MeshForwardBody::ConnectorStateDiscover {
                request_json: request_json.to_owned(),
            },
            MeshForwardBody::PolicyBundleStatus {
                request_json: request_json.to_owned(),
            },
            MeshForwardBody::StreamOpen {
                request_json: request_json.to_owned(),
            },
            MeshForwardBody::StreamPoll {
                request_json: request_json.to_owned(),
            },
            MeshForwardBody::StreamAck {
                request_json: request_json.to_owned(),
            },
            MeshForwardBody::StreamClose {
                request_json: request_json.to_owned(),
            },
        ] {
            let method = body.method();
            let result = fcp_async_core::runtime::block_on_sync(
                router.forward(&TailscaleNodeId::new("node-b"), body),
            )
            .unwrap();
            let Err(MeshForwardFailure::NotDelivered { detail, .. }) = result else {
                panic!("{method} must refuse plaintext transport before delivery");
            };
            assert!(detail.contains("HTTPS"), "{method}: {detail}");
            assert!(!detail.contains("must-not-leak"));
            assert!(!detail.contains("caller data"));
            assert!(!detail.contains("private-principal"));
            assert_eq!(router.forward_usage().unwrap(), MeshForwardUsage::default());
            assert_eq!(
                router.cancellation_usage().unwrap(),
                MeshForwardUsage::default()
            );
            assert_eq!(
                router.stream_polls.snapshot().unwrap(),
                MeshForwardUsage::default()
            );
            assert_eq!(
                router.stream_settlements.snapshot().unwrap(),
                MeshForwardUsage::default()
            );
        }
    }

    fn write_key_file(dir: &tempfile::TempDir, key: &Ed25519SigningKey) -> String {
        let path = dir.path().join("mesh.key");
        std::fs::write(&path, hex::encode(key.to_bytes())).unwrap();
        path.display().to_string()
    }

    fn peers_json(entries: &[(&str, &Ed25519SigningKey)]) -> String {
        serde_json::to_string(
            &entries
                .iter()
                .enumerate()
                .map(|(index, (id, key))| {
                    serde_json::json!({
                        "node_id": id,
                        "endpoint": format!("http://127.0.0.1:{}", 19_000 + index),
                        "public_key_hex": hex::encode(key.verifying_key().to_bytes()),
                    })
                })
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    #[test]
    fn unset_environment_means_host_first() {
        assert!(
            MeshRoutingSettings::from_lookup(|_| None)
                .unwrap()
                .is_none()
        );
        assert!(
            MeshRoutingSettings::from_lookup(
                |name| (name == HRW_LOCAL_NODE_ENV).then(|| "node-a".to_owned())
            )
            .unwrap()
            .is_none(),
            "HRW routing alone does not opt into mesh forwarding"
        );
    }

    #[test]
    fn partial_configuration_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let key = Ed25519SigningKey::generate();
        let key_file = write_key_file(&dir, &key);
        let peers = peers_json(&[("node-b", &Ed25519SigningKey::generate())]);

        let only_node = |name: &str| (name == MESH_NODE_ID_ENV).then(|| "node-a".to_owned());
        assert!(MeshRoutingSettings::from_lookup(only_node).is_err());

        let no_peers = |name: &str| match name {
            MESH_NODE_ID_ENV => Some("node-a".to_owned()),
            MESH_SIGNING_KEY_FILE_ENV => Some(key_file.clone()),
            _ => None,
        };
        assert!(MeshRoutingSettings::from_lookup(no_peers).is_err());

        let no_node = |name: &str| match name {
            MESH_SIGNING_KEY_FILE_ENV => Some(key_file.clone()),
            MESH_PEERS_ENV => Some(peers.clone()),
            _ => None,
        };
        assert!(MeshRoutingSettings::from_lookup(no_node).is_err());

        let both_peer_sources = |name: &str| match name {
            MESH_NODE_ID_ENV => Some("node-a".to_owned()),
            MESH_SIGNING_KEY_FILE_ENV => Some(key_file.clone()),
            MESH_PEERS_ENV | MESH_PEERS_FILE_ENV => Some(peers.clone()),
            _ => None,
        };
        assert!(MeshRoutingSettings::from_lookup(both_peer_sources).is_err());

        let zero_timeout = |name: &str| match name {
            MESH_NODE_ID_ENV => Some("node-a".to_owned()),
            MESH_SIGNING_KEY_FILE_ENV => Some(key_file.clone()),
            MESH_PEERS_ENV => Some(peers.clone()),
            MESH_FORWARD_TIMEOUT_MS_ENV => Some("0".to_owned()),
            _ => None,
        };
        assert!(MeshRoutingSettings::from_lookup(zero_timeout).is_err());
    }

    #[test]
    fn rejects_malformed_key_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.key");
        for contents in ["not hex", "abcd", ""] {
            std::fs::write(&path, contents).unwrap();
            assert!(
                read_signing_key_file(&path).is_err(),
                "{contents:?} must be rejected"
            );
        }
        assert!(read_signing_key_file(&dir.path().join("missing.key")).is_err());
    }

    #[test]
    fn full_configuration_builds_router_and_falls_back_to_hrw_node_id() {
        let dir = tempfile::tempdir().unwrap();
        let key = Ed25519SigningKey::generate();
        let key_file = write_key_file(&dir, &key);
        let peer_key = Ed25519SigningKey::generate();
        let peers = peers_json(&[("node-a", &key), ("node-b", &peer_key)]);
        let lookup = |name: &str| match name {
            HRW_LOCAL_NODE_ENV => Some("node-a".to_owned()),
            MESH_SIGNING_KEY_FILE_ENV => Some(key_file.clone()),
            MESH_PEERS_ENV => Some(peers.clone()),
            MESH_FORWARD_TIMEOUT_MS_ENV => Some("2500".to_owned()),
            _ => None,
        };
        let settings = MeshRoutingSettings::from_lookup(lookup).unwrap().unwrap();
        assert_eq!(settings.node_id.as_str(), "node-a");
        assert_eq!(settings.forward_timeout, Duration::from_millis(2500));
        assert!(!format!("{settings:?}").contains(&hex::encode(key.to_bytes())));
        let router = MeshRouter::new(settings).unwrap();
        assert_eq!(router.local_node().as_str(), "node-a");
        assert_eq!(
            router.directory().len(),
            1,
            "local node is not its own peer"
        );
    }

    #[test]
    fn inbound_acceptance_verifies_and_rejects_replays() {
        let dir = tempfile::tempdir().unwrap();
        let key_a = Ed25519SigningKey::generate();
        let key_b = Ed25519SigningKey::generate();
        let peers = peers_json(&[("node-a", &key_a), ("node-b", &key_b)]);
        let key_file = write_key_file(&dir, &key_b);
        let router = MeshRouter::new(
            MeshRoutingSettings::from_lookup(|name| match name {
                MESH_NODE_ID_ENV => Some("node-b".to_owned()),
                MESH_SIGNING_KEY_FILE_ENV => Some(key_file.clone()),
                MESH_PEERS_ENV => Some(peers.clone()),
                _ => None,
            })
            .unwrap()
            .unwrap(),
        )
        .unwrap();
        let envelope = MeshForwardEnvelope::sign(
            &key_a,
            TailscaleNodeId::new("node-a"),
            TailscaleNodeId::new("node-b"),
            unix_now_ms(),
            MeshForwardBody::Introspect {
                connector_id: "fcp.test:utility:1.0.0".to_owned(),
            },
        )
        .unwrap();
        router.accept_inbound(&envelope).unwrap();
        assert!(matches!(
            router.accept_inbound(&envelope),
            Err(MeshForwardError::Replayed { .. })
        ));
        let reply = router.sign_reply(&envelope, 200, "{}".to_owned());
        let origin_directory =
            MeshPeerDirectory::from_json(TailscaleNodeId::new("node-a"), &peers).unwrap();
        reply.verify_for(&envelope, &origin_directory).unwrap();
    }

    #[test]
    fn failure_classification_controls_retry() {
        let not_delivered = MeshForwardFailure::NotDelivered {
            peer: "node-b".to_owned(),
            detail: "connection refused".to_owned(),
        };
        let rejected = MeshForwardFailure::Rejected {
            peer: "node-b".to_owned(),
            status: 401,
            detail: "unsigned refusal".to_owned(),
        };
        let unknown = MeshForwardFailure::OutcomeUnknown {
            peer: "node-b".to_owned(),
            detail: "timeout".to_owned(),
        };
        assert!(not_delivered.safe_to_retry());
        assert!(!rejected.safe_to_retry());
        assert!(!unknown.safe_to_retry());
        assert!(rejected.summary().contains("outcome unknown"));
        assert!(unknown.summary().contains("outcome unknown"));
        assert_eq!(rejected.peer(), "node-b");
    }

    #[test]
    fn forward_to_unreachable_peer_is_not_delivered() {
        let dir = tempfile::tempdir().unwrap();
        let key_a = Ed25519SigningKey::generate();
        // Bind and immediately drop a listener to get a closed local port.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let peers = serde_json::to_string(&serde_json::json!([{
            "node_id": "node-b",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "public_key_hex": hex::encode(Ed25519SigningKey::generate().verifying_key().to_bytes()),
        }]))
        .unwrap();
        let key_file = write_key_file(&dir, &key_a);
        let router = MeshRouter::new(
            MeshRoutingSettings::from_lookup(|name| match name {
                MESH_NODE_ID_ENV => Some("node-a".to_owned()),
                MESH_SIGNING_KEY_FILE_ENV => Some(key_file.clone()),
                MESH_PEERS_ENV => Some(peers.clone()),
                _ => None,
            })
            .unwrap()
            .unwrap(),
        )
        .unwrap();
        let result = fcp_async_core::runtime::block_on_sync(router.forward(
            &TailscaleNodeId::new("node-b"),
            MeshForwardBody::Introspect {
                connector_id: "fcp.test:utility:1.0.0".to_owned(),
            },
        ))
        .expect("runtime");
        let failure = result.expect_err("closed port cannot answer");
        assert!(
            failure.safe_to_retry(),
            "connect failure must be retryable: {failure:?}"
        );
        let advertisements =
            fcp_async_core::runtime::block_on_sync(router.peer_advertisements()).expect("runtime");
        assert!(advertisements.is_empty());
        let unknown_peer = fcp_async_core::runtime::block_on_sync(router.forward(
            &TailscaleNodeId::new("node-z"),
            MeshForwardBody::Introspect {
                connector_id: "fcp.test:utility:1.0.0".to_owned(),
            },
        ))
        .expect("runtime");
        assert!(matches!(
            unknown_peer,
            Err(MeshForwardFailure::NotDelivered { .. })
        ));
    }

    // A real TCP peer reads the entire signed invoke before deciding how to
    // answer. This exercises reqwest's delivery classification, not a model
    // of it. Both accept and I/O are bounded so a regression cannot hang CI.
    fn forward_after_receipt(
        respond: impl FnOnce(MeshForwardEnvelope, Ed25519SigningKey) -> Option<(u16, String)>
        + Send
        + 'static,
    ) -> Result<MeshForwardReply, MeshForwardFailure> {
        use std::io::{BufRead, BufReader, Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let peer_key = Ed25519SigningKey::generate();
        let router = MeshRouter::new(MeshRoutingSettings {
            node_id: TailscaleNodeId::new("node-a"),
            signing_key: Ed25519SigningKey::generate(),
            peers_json: serde_json::json!([{
                "node_id": "node-b",
                "endpoint": endpoint,
                "public_key_hex": hex::encode(peer_key.verifying_key().to_bytes()),
            }])
            .to_string(),
            forward_timeout: Duration::from_secs(5),
        })
        .unwrap();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "forward never connected");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let envelope = {
                let mut reader = BufReader::new(&mut socket);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line, "POST /rpc/mesh/forward HTTP/1.1\r\n");
                let mut content_length = None;
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    assert!(!line.is_empty(), "EOF in request headers");
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        content_length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let length = content_length.expect("known-length signed envelope");
                assert!(length < 64 * 1024);
                let mut bytes = vec![0; length];
                reader.read_exact(&mut bytes).unwrap();
                serde_json::from_slice::<MeshForwardEnvelope>(&bytes).unwrap()
            };
            assert!(matches!(&envelope.body, MeshForwardBody::Invoke { .. }));
            if let Some((status, body)) = respond(envelope, peer_key) {
                // Including Location pins redirect refusal as well as errors.
                let header = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nLocation: /must-not-retry\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(header.as_bytes()).unwrap();
                // The client may close without reading an unsigned error body.
                let _ = socket.write_all(body.as_bytes());
            }
        });
        let result = fcp_async_core::runtime::block_on_sync(router.forward(
            &TailscaleNodeId::new("node-b"),
            MeshForwardBody::Invoke {
                request_json: r#"{"operation":"non_idempotent_write","capability_token":"private-test-token","input":{"private":"caller data"}}"#.to_owned(),
                asserted_principal: Some("test-principal".to_owned()),
                origin_attempt_id: None,
            },
        ))
        .expect("runtime");
        server
            .join()
            .expect("peer must receive the complete invoke");
        result
    }

    #[test]
    fn forward_eof_after_request_receipt_is_not_retryable() {
        let failure = forward_after_receipt(|_, _| None).unwrap_err();
        assert!(matches!(failure, MeshForwardFailure::OutcomeUnknown { .. }));
        assert!(!failure.safe_to_retry(), "lost reply cannot justify fanout");
    }

    #[test]
    fn forward_unsigned_http_status_never_proves_non_execution() {
        for status in [301, 307, 400, 401, 403, 409, 421, 429, 500, 502, 503, 504] {
            let failure = forward_after_receipt(move |_, _| {
                Some((status, "secret-from-unsigned-error-body".to_owned()))
            })
            .unwrap_err();
            assert!(matches!(
                failure,
                MeshForwardFailure::Rejected { status: actual, .. } if actual == status
            ));
            assert!(
                !failure.safe_to_retry(),
                "HTTP {status} cannot justify fanout"
            );
            assert!(
                !failure
                    .summary()
                    .contains("secret-from-unsigned-error-body")
            );
        }
    }

    #[test]
    fn forward_loopback_credentials_ignore_ambient_proxy_configuration() {
        const CHILD_MARKER: &str = "FCP_TEST_MESH_FORWARD_PROXY_CHILD";
        if std::env::var_os(CHILD_MARKER).is_some() {
            let reply = forward_after_receipt(|envelope, peer_key| {
                let reply = MeshForwardReply::sign(
                    &peer_key,
                    TailscaleNodeId::new("node-b"),
                    &envelope,
                    200,
                    "{\"direct_peer\":true}".to_owned(),
                );
                Some((200, serde_json::to_string(&reply).unwrap()))
            })
            .expect("literal-loopback requests must reach the authenticated peer directly");
            assert_eq!(reply.body_json, "{\"direct_peer\":true}");
            return;
        }

        // Use a child test process so parallel tests never observe mutated
        // process-global proxy settings. An inherited bypass list is explicitly
        // cleared: only the router's policy may exempt the loopback request.
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let current_test = std::thread::current();
        let test_name = current_test.name().expect("named test thread");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", test_name, "--nocapture"]);
        child.env(CHILD_MARKER, "1");
        for name in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            child.env(name, &proxy_url);
        }
        child.env("NO_PROXY", "").env("no_proxy", "");
        child
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = child.spawn().expect("proxy-isolated mesh test process");
        let child_deadline = Instant::now() + Duration::from_secs(20);
        while child
            .try_wait()
            .expect("inspect child test status")
            .is_none()
        {
            if Instant::now() >= child_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("proxy-isolated mesh test exceeded its process deadline");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().expect("collect child test result");
        assert!(
            matches!(proxy.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "mesh transport must not open a connection to an ambient proxy"
        );
        assert!(
            output.status.success(),
            "direct mesh transport failed with ambient proxies: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "the child process must execute the selected regression test"
        );
    }

    #[test]
    fn forward_malformed_success_reply_is_not_retryable() {
        let failure =
            forward_after_receipt(|_, _| Some((200, "not a signed reply".to_owned()))).unwrap_err();
        assert!(matches!(failure, MeshForwardFailure::InvalidReply { .. }));
        assert!(!failure.safe_to_retry());
    }

    #[test]
    fn forward_signed_executor_error_is_a_result_not_failover() {
        let reply = forward_after_receipt(|envelope, key| {
            let reply = MeshForwardReply::sign(
                &key,
                TailscaleNodeId::new("node-b"),
                &envelope,
                500,
                "{\"error\":\"operation failed after acceptance\"}".to_owned(),
            );
            Some((200, serde_json::to_string(&reply).unwrap()))
        })
        .unwrap();
        assert_eq!(reply.status, 500);
        assert_eq!(reply.served_by.as_str(), "node-b");
        assert!(
            reply
                .body_json
                .contains("operation failed after acceptance")
        );
    }

    #[test]
    fn forward_wrong_signer_reply_is_not_retryable() {
        let failure = forward_after_receipt(|envelope, _| {
            let reply = MeshForwardReply::sign(
                &Ed25519SigningKey::generate(),
                TailscaleNodeId::new("node-b"),
                &envelope,
                200,
                "{}".to_owned(),
            );
            Some((200, serde_json::to_string(&reply).unwrap()))
        })
        .unwrap_err();
        assert!(matches!(failure, MeshForwardFailure::InvalidReply { .. }));
        assert!(!failure.safe_to_retry());
    }

    #[test]
    fn router_loads_admission_limits_without_ambient_environment() {
        assert!(MeshRouter::from_lookup(|_| None).unwrap().is_none());
        for variable in LIMIT_ENV_KEYS {
            assert!(
                MeshRouter::from_lookup(|name| { (name == variable).then(|| "8".to_owned()) })
                    .is_err(),
                "a limit alone must not silently disable mesh routing"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let key_file = write_key_file(&dir, &Ed25519SigningKey::generate());
        let peers = peers_json(&[("node-b", &Ed25519SigningKey::generate())]);
        let router = MeshRouter::from_lookup(|name| match name {
            MESH_NODE_ID_ENV => Some("node-a".to_owned()),
            MESH_SIGNING_KEY_FILE_ENV => Some(key_file.clone()),
            MESH_PEERS_ENV => Some(peers.clone()),
            MESH_FORWARD_MAX_IN_FLIGHT_ENV => Some("8".to_owned()),
            MESH_FORWARD_MAX_PER_PEER_ENV => Some("2".to_owned()),
            MESH_FORWARD_MAX_REQUEST_BYTES_ENV => Some("4096".to_owned()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            router.forward_limits(),
            MeshForwardLimits {
                max_in_flight: 8,
                max_per_peer: 2,
                max_request_bytes: 4096,
                ..MeshForwardLimits::default()
            }
        );
        assert_eq!(router.forward_usage().unwrap(), MeshForwardUsage::default());
    }

    #[test]
    fn forward_byte_admission_refuses_without_connecting_to_the_peer() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let router = MeshRouter::with_forward_limits(
            MeshRoutingSettings {
                node_id: TailscaleNodeId::new("node-a"),
                signing_key: Ed25519SigningKey::generate(),
                peers_json: serde_json::json!([{
                    "node_id": "node-b",
                    "endpoint": format!("http://{}", listener.local_addr().unwrap()),
                    "public_key_hex": hex::encode(Ed25519SigningKey::generate().verifying_key().to_bytes()),
                }]).to_string(),
                forward_timeout: Duration::from_secs(1),
            },
            MeshForwardLimits {
                max_in_flight: 1,
                max_per_peer: 1,
                max_request_bytes: 1,
                ..MeshForwardLimits::default()
            },
        ).unwrap();
        let failure = fcp_async_core::runtime::block_on_sync(router.forward(
            &TailscaleNodeId::new("node-b"),
            MeshForwardBody::Introspect {
                connector_id: "fcp.test:utility:1.0.0".to_owned(),
            },
        ))
        .unwrap()
        .unwrap_err();
        assert!(failure.safe_to_retry());
        assert!(failure.summary().contains("request_byte_limit"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(router.forward_usage().unwrap(), MeshForwardUsage::default());
    }

    #[test]
    fn mesh_router_peer_advertisements_future_is_send() {
        fn assert_send<F: std::future::Future + Send>(_f: F) {}
        let router = MeshRouter::new(MeshRoutingSettings {
            node_id: TailscaleNodeId::new("node-a"),
            signing_key: Ed25519SigningKey::generate(),
            peers_json: "[]".to_owned(),
            forward_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_send(router.peer_advertisements());
    }
}
