//! Durable activation of owner-signed zone policies at the live host boundary.
//!
//! Owner keys are pinned independently at startup. A signed bundle authorizes
//! exactly one canonical `ZonePolicy` object. Sequence and predecessor checks,
//! accepted bundle identities, and the active revision survive restart. Disk
//! commits and publication share one mutex; admission only attempts that mutex
//! and never waits for filesystem work or falls back to an older policy.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use fcp_crypto::{Ed25519Signature, Ed25519VerifyingKey, canonicalize::to_deterministic_cbor};
use fcp_prelude::{
    ObjectEncryptionKind, PolicyBundle, ZoneId, ZonePolicyObject, compute_policy_bundle_hash,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{BudgetPolicyEngine, HostError, HostResult};

/// Path to the independently trusted startup configuration.
pub const SIGNED_POLICY_CONFIG_ENV: &str = "FCP_HOST_SIGNED_POLICY_FILE";
/// The sole policy schema supported by this activation boundary.
pub const SIGNED_ZONE_POLICY_SCHEMA: &str = "fcp.core:ZonePolicy@1.0.0";
/// Maximum encoded activation, configuration, or complete durable state size.
pub const MAX_SIGNED_POLICY_BYTES: usize = 1024 * 1024;
const MAX_ZONES: usize = 16;
const MAX_ACCEPTED_BUNDLES: usize = 1024;
const STORE_SCHEMA: &str = "fcp.host.signed-policy-state.v1";
const INITIALIZED: &[u8] = b"FCP-HOST-SIGNED-POLICY-STATE-V1\n";
const STATE_FILE: &str = "state.json";
const STAGE_FILE: &str = "state.json.next";
const LOCK_FILE: &str = "state.lock";

/// Startup trust roots and a private, existing absolute state directory.
///
/// The zone roster and owner pins are immutable for this state directory.
/// Reconfiguration must preserve accepted history; replacing pins is not an
/// implicit permission to initialize a new policy sequence.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicyConfig {
    /// Existing owner-only directory for the lock, snapshot and staged commit.
    pub state_dir: PathBuf,
    /// Independently trusted owners; one entry for every managed zone.
    pub zones: Vec<SignedPolicyZoneConfig>,
}

/// An independently pinned owner for a single execution zone.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicyZoneConfig {
    /// Exact zone whose signed policy may be activated.
    pub zone_id: ZoneId,
    /// Signature key label, also bound to the independently configured key.
    pub owner_key_id: String,
    /// Hex encoded Ed25519 public key (32 bytes).
    pub owner_public_key_hex: String,
}

/// The signed bundle and the one object whose canonical hash it authorizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicyActivation {
    /// Signed identity, sequence, predecessor and object reference.
    pub bundle: PolicyBundle,
    /// Exact object-ID to policy mapping, with no unreferenced objects.
    pub objects: BTreeMap<String, Value>,
}

/// Inspectable activation metadata; expired policy remains visible here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyStatus {
    /// Managed execution zone.
    pub zone_id: ZoneId,
    /// Whether an owner-signed policy has ever been committed for this zone.
    pub initialized: bool,
    /// Whether the current policy is valid at the host's monotonic clock floor.
    pub usable: bool,
    /// Durable revision of this zone's last activation; zero before activation.
    pub revision: u64,
    /// Current signed bundle identity, if initialized.
    pub bundle_id: Option<String>,
    /// Current owner's sequence number, if initialized.
    pub policy_seq: Option<u64>,
    /// Current signed bundle hash, if initialized.
    pub bundle_hash: Option<String>,
    /// Signed creation time, if initialized.
    pub created_at: Option<DateTime<Utc>>,
    /// Durable host activation time, if initialized.
    pub activated_at: Option<DateTime<Utc>>,
}

/// Result of committing or idempotently acknowledging an activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyActivationResult {
    /// False only for the already active, identical signed bundle.
    pub changed: bool,
    /// Metadata observed in the same serialized transaction.
    pub status: SignedPolicyStatus,
}

struct Authority {
    key_id: String,
    public_key_hex: String,
    verifier: Ed25519VerifyingKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema: String,
    revision: u64,
    zones: BTreeMap<String, StoredZone>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredZone {
    owner_key_id: String,
    owner_public_key_hex: String,
    current: Option<StoredActivation>,
    // Retain prior identities so an old ID cannot be re-signed with new meaning.
    accepted: BTreeMap<String, [u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredActivation {
    activation: SignedPolicyActivation,
    revision: u64,
    activated_at: DateTime<Utc>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckedSnapshot {
    snapshot: Snapshot,
    checksum: [u8; 32],
}

struct VerifiedPolicy {
    policy: ZonePolicyObject,
    fingerprint: [u8; 32],
    valid_after_ms: u64,
    expires_at_ms: Option<u64>,
}

impl VerifiedPolicy {
    fn usable_at(&self, now_ms: u64) -> bool {
        now_ms >= self.valid_after_ms && self.expires_at_ms.is_none_or(|expiry| now_ms < expiry)
    }
}

struct Inner {
    snapshot: Snapshot,
    policies: HashMap<ZoneId, VerifiedPolicy>,
    failed: bool,
    clock_ms: u64,
    clock_at: Instant,
}

impl Inner {
    fn observe_time(&mut self) -> HostResult<u64> {
        let observed_at = Instant::now();
        let elapsed = u64::try_from(observed_at.duration_since(self.clock_at).as_millis())
            .unwrap_or(u64::MAX);
        let monotonic = self.clock_ms.saturating_add(elapsed);
        let wall = wall_time_ms()?;
        // Retain the original anchor while wall time is behind it. Resetting
        // after every read would discard submillisecond elapsed time and let
        // sufficiently frequent reads freeze expiry during a wall-clock step.
        if wall >= monotonic {
            self.clock_ms = wall;
            self.clock_at = observed_at;
        }
        Ok(wall.max(monotonic))
    }
}

/// Exclusive, durable owner-authorized policy source for the live host.
pub struct SignedPolicyStore {
    authorities: HashMap<ZoneId, Authority>,
    inner: Mutex<Inner>,
    #[cfg(unix)]
    storage: Storage,
}

impl SignedPolicyStore {
    /// Open the configured store, or return `None` when the feature is absent.
    /// Invalid, missing or untrusted configured files are always errors.
    ///
    /// # Errors
    /// Returns an error for invalid configuration or unavailable durable state.
    pub fn from_env() -> HostResult<Option<Arc<Self>>> {
        let Some(path) = std::env::var_os(SIGNED_POLICY_CONFIG_ENV) else {
            return Ok(None);
        };
        #[cfg(unix)]
        {
            let path = PathBuf::from(path);
            require_absolute(&path)?;
            let owner = rustix::process::geteuid().as_raw();
            let bytes = read_private_file(&path, owner)?
                .ok_or_else(|| invalid("configured trust file is missing"))?;
            let config = serde_json::from_slice(&bytes)
                .map_err(|_| invalid("configured trust file is invalid"))?;
            Self::open(config).map(|store| Some(Arc::new(store)))
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(unavailable(
                "protected policy state requires Unix file permissions",
            ))
        }
    }

    /// Open and verify durable state while retaining exclusive writer ownership.
    /// A complete staged successor is recovered before any read is available.
    ///
    /// # Errors
    /// Refuses changed trust roots, concurrent writers, incomplete recovery,
    /// corrupt or missing initialized state, and unprotected filesystem paths.
    pub fn open(config: SignedPolicyConfig) -> HostResult<Self> {
        #[cfg(unix)]
        {
            Self::open_unix(config)
        }
        #[cfg(not(unix))]
        {
            let _ = config;
            Err(unavailable(
                "protected policy state requires Unix file permissions",
            ))
        }
    }

    #[cfg(unix)]
    fn open_unix(config: SignedPolicyConfig) -> HostResult<Self> {
        let authorities = authorities(&config)?;
        let storage = Storage::open(&config.state_dir)?;
        let initialized = storage.initialized()?;
        let current = storage.read_snapshot(STATE_FILE)?;
        if initialized && current.is_none() {
            return Err(unavailable("initialized policy state is missing"));
        }
        let now_ms = wall_time_ms()?;
        if let Some(current) = &current {
            verify_snapshot(current, &authorities, now_ms)?;
        }
        let staged = storage.read_snapshot(STAGE_FILE)?;
        let snapshot = if let Some(staged) = staged {
            verify_snapshot(&staged, &authorities, now_ms)?;
            match &current {
                Some(current) => require_successor(current, &staged)?,
                None if staged.revision == 0 => {}
                None => {
                    return Err(unavailable(
                        "staged policy state has no committed predecessor",
                    ));
                }
            }
            storage.install_staged()?;
            staged
        } else if let Some(current) = current {
            current
        } else {
            let snapshot = empty_snapshot(&authorities);
            let bytes = encode_snapshot(&snapshot)?;
            storage.commit(&bytes, None)?;
            snapshot
        };
        let policies = verify_snapshot(&snapshot, &authorities, now_ms)?;
        if !initialized {
            storage.mark_initialized()?;
        }
        Ok(Self {
            authorities,
            inner: Mutex::new(Inner {
                snapshot,
                policies,
                failed: false,
                clock_ms: now_ms,
                clock_at: Instant::now(),
            }),
            storage,
        })
    }

    /// Whether this source, including its uninitialized state, owns the zone.
    #[must_use]
    pub fn manages_zone(&self, zone: &ZoneId) -> bool {
        self.authorities.contains_key(zone)
    }

    /// Read one policy without waiting for a commit or touching the filesystem.
    /// `None` means only that this store does not manage the requested zone.
    ///
    /// # Errors
    /// Configured uninitialized, expired, busy or failed stores deny reads.
    pub fn policy(&self, zone: &ZoneId) -> HostResult<Option<ZonePolicyObject>> {
        if !self.manages_zone(zone) {
            return Ok(None);
        }
        let mut inner = self.read_inner()?;
        let now_ms = inner.observe_time()?;
        let policy = active_policy(&inner, zone, now_ms)?;
        Ok(Some(policy.policy.clone()))
    }

    /// Read all managed policies from a single in-memory revision.
    ///
    /// # Errors
    /// Fails when any managed zone is uninitialized, expired or unavailable.
    pub fn policies(&self) -> HostResult<HashMap<ZoneId, ZonePolicyObject>> {
        let mut inner = self.read_inner()?;
        let now_ms = inner.observe_time()?;
        self.authorities
            .keys()
            .map(|zone| {
                Ok((
                    zone.clone(),
                    active_policy(&inner, zone, now_ms)?.policy.clone(),
                ))
            })
            .collect()
    }

    /// Inspect metadata without cloning policy bodies or performing disk work.
    /// Expired policies have `usable: false` and retain their signed identity.
    ///
    /// # Errors
    /// Fails for unmanaged zones, contention, or a latched persistence failure.
    pub fn status(&self, zone: &ZoneId) -> HostResult<SignedPolicyStatus> {
        if !self.manages_zone(zone) {
            return Err(invalid("zone is not managed by signed policy"));
        }
        let mut inner = self.read_inner()?;
        let now_ms = inner.observe_time()?;
        status(&inner, zone, now_ms)
    }

    /// Require the captured policy revision immediately before a physical effect.
    /// This check neither clones a policy nor blocks on a committing writer.
    ///
    /// # Errors
    /// Fails for a changed revision, unusable policy, contention or storage latch.
    pub fn require_revision(&self, zone: &ZoneId, revision: u64) -> HostResult<()> {
        let mut inner = self.read_inner()?;
        let now_ms = inner.observe_time()?;
        active_policy(&inner, zone, now_ms)?;
        let current = inner
            .snapshot
            .zones
            .get(zone.as_str())
            .and_then(|entry| entry.current.as_ref())
            .ok_or_else(|| unavailable("managed zone has no activated policy"))?;
        if current.revision != revision {
            return Err(unavailable("signed policy changed before dispatch"));
        }
        Ok(())
    }

    /// Verify, durably commit, and publish an owner-signed activation.
    ///
    /// This synchronous operation belongs on a bounded native worker. Once disk
    /// mutation starts it must finish even if its HTTP caller disconnects.
    ///
    /// # Errors
    /// Rejects invalid signatures, objects, time, monotonic transitions and
    /// capacity overflow. An uncertain persistence failure latches this store
    /// unavailable until a fresh open verifies or recovers the durable state.
    pub fn activate(
        &self,
        activation: SignedPolicyActivation,
    ) -> HostResult<SignedPolicyActivationResult> {
        #[cfg(unix)]
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| unavailable("policy state lock is poisoned"))?;
            if inner.failed {
                return Err(unavailable("policy persistence failure requires recovery"));
            }
            let now_ms = inner.observe_time()?;
            let zone = activation.bundle.zone_id.clone();
            let authority = self
                .authorities
                .get(&zone)
                .ok_or_else(|| invalid("bundle zone is not configured"))?;
            let verified = verify_activation(&activation, authority, now_ms)?;
            if !verified.usable_at(now_ms) {
                return Err(invalid("policy is not currently usable"));
            }
            let entry = inner
                .snapshot
                .zones
                .get(zone.as_str())
                .ok_or_else(|| unavailable("managed zone state is missing"))?;
            if entry.current.as_ref().is_some_and(|current| {
                current.activation.bundle.bundle_id == activation.bundle.bundle_id
            }) && entry.accepted.get(&activation.bundle.bundle_id) == Some(&verified.fingerprint)
            {
                // An idempotent acknowledgement still promises durable custody.
                // Validate that promise on the native writer, even though no
                // new revision is needed. Admission reads remain memory-only.
                let checksum = snapshot_checksum(&inner.snapshot)?;
                inner.failed = true;
                self.storage.require_current(Some(checksum))?;
                if self.storage.read_snapshot(STAGE_FILE)?.is_some() {
                    return Err(unavailable("unresolved policy stage requires recovery"));
                }
                inner.failed = false;
                let now_ms = inner.observe_time()?;
                return Ok(SignedPolicyActivationResult {
                    changed: false,
                    status: status(&inner, &zone, now_ms)?,
                });
            }
            require_transition(entry, &activation.bundle, &verified.fingerprint)?;
            let revision = inner
                .snapshot
                .revision
                .checked_add(1)
                .ok_or_else(|| invalid("policy revision is exhausted"))?;
            let activated_at = DateTime::<Utc>::from_timestamp_millis(
                i64::try_from(now_ms).map_err(|_| invalid("host time is out of range"))?,
            )
            .ok_or_else(|| invalid("host time is out of range"))?;
            let mut successor = inner.snapshot.clone();
            successor.revision = revision;
            let next = successor
                .zones
                .get_mut(zone.as_str())
                .ok_or_else(|| unavailable("managed zone state is missing"))?;
            next.accepted
                .insert(activation.bundle.bundle_id.clone(), verified.fingerprint);
            next.current = Some(StoredActivation {
                activation,
                revision,
                activated_at,
            });
            // Capacity and serialization failures happen before the storage latch.
            let bytes = encode_snapshot(&successor)?;
            let previous_checksum = snapshot_checksum(&inner.snapshot)?;
            inner.failed = true;
            self.storage.commit(&bytes, Some(previous_checksum))?;
            inner.snapshot = successor;
            inner.policies.insert(zone.clone(), verified);
            inner.failed = false;
            let now_ms = inner.observe_time()?;
            Ok(SignedPolicyActivationResult {
                changed: true,
                status: status(&inner, &zone, now_ms)?,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = activation;
            Err(unavailable(
                "protected policy state requires Unix file permissions",
            ))
        }
    }

    fn read_inner(&self) -> HostResult<MutexGuard<'_, Inner>> {
        let inner = self
            .inner
            .try_lock()
            .map_err(|_| unavailable("policy state is committing or unavailable"))?;
        if inner.failed {
            return Err(unavailable("policy persistence failure requires recovery"));
        }
        Ok(inner)
    }
}

fn active_policy<'a>(
    inner: &'a Inner,
    zone: &ZoneId,
    now_ms: u64,
) -> HostResult<&'a VerifiedPolicy> {
    let policy = inner
        .policies
        .get(zone)
        .ok_or_else(|| unavailable("managed zone has no activated policy"))?;
    if !policy.usable_at(now_ms) {
        return Err(unavailable(
            "activated signed policy is not currently usable",
        ));
    }
    Ok(policy)
}

fn status(inner: &Inner, zone: &ZoneId, now_ms: u64) -> HostResult<SignedPolicyStatus> {
    let entry = inner
        .snapshot
        .zones
        .get(zone.as_str())
        .ok_or_else(|| invalid("zone is not managed by signed policy"))?;
    let current = entry.current.as_ref();
    Ok(SignedPolicyStatus {
        zone_id: zone.clone(),
        initialized: current.is_some(),
        usable: inner
            .policies
            .get(zone)
            .is_some_and(|policy| policy.usable_at(now_ms)),
        revision: current.map_or(0, |current| current.revision),
        bundle_id: current.map(|current| current.activation.bundle.bundle_id.clone()),
        policy_seq: current.map(|current| current.activation.bundle.policy_seq),
        bundle_hash: current.map(|current| current.activation.bundle.bundle_hash.clone()),
        created_at: current.and_then(|current| current.activation.bundle.created_at),
        activated_at: current.map(|current| current.activated_at),
    })
}

fn authorities(config: &SignedPolicyConfig) -> HostResult<HashMap<ZoneId, Authority>> {
    bounded_json(config)?;
    if config.zones.is_empty() || config.zones.len() > MAX_ZONES {
        return Err(invalid(
            "configure between one and sixteen signed policy zones",
        ));
    }
    let mut result = HashMap::new();
    for zone in &config.zones {
        require_identifier(&zone.owner_key_id)?;
        if zone.owner_public_key_hex.len() != 64 {
            return Err(invalid(
                "owner public key must be exactly 32 hex encoded bytes",
            ));
        }
        let bytes: [u8; 32] = hex::decode(&zone.owner_public_key_hex)
            .map_err(|_| invalid("owner public key is invalid"))?
            .try_into()
            .map_err(|_| invalid("owner public key has the wrong length"))?;
        let verifier = Ed25519VerifyingKey::from_bytes(&bytes)
            .map_err(|_| invalid("owner public key is invalid"))?;
        let authority = Authority {
            key_id: zone.owner_key_id.clone(),
            public_key_hex: hex::encode(bytes),
            verifier,
        };
        if result.insert(zone.zone_id.clone(), authority).is_some() {
            return Err(invalid("signed policy zones must be unique"));
        }
    }
    Ok(result)
}

fn verify_activation(
    activation: &SignedPolicyActivation,
    authority: &Authority,
    now_ms: u64,
) -> HostResult<VerifiedPolicy> {
    for object in activation.objects.values() {
        require_json_depth(object)?;
    }
    bounded_json(activation)?;
    let bundle = &activation.bundle;
    bundle
        .validate()
        .map_err(|_| invalid("bundle structure is invalid"))?;
    require_identifier(&bundle.bundle_id)?;
    if let Some(previous) = &bundle.previous_bundle {
        require_identifier(previous)?;
    }
    if bundle.policy_seq == 0 || bundle.policies.len() != 1 || activation.objects.len() != 1 {
        return Err(invalid(
            "a positive sequence and exactly one policy reference and object are required",
        ));
    }
    let reference = &bundle.policies[0];
    require_identifier(&reference.object_id)?;
    if reference.schema_id != SIGNED_ZONE_POLICY_SCHEMA {
        return Err(invalid("only fcp.core:ZonePolicy@1.0.0 may be activated"));
    }
    if bundle.signature.key_id != authority.key_id {
        return Err(invalid(
            "bundle signature does not name the independently pinned owner",
        ));
    }
    let expected = compute_policy_bundle_hash(
        &bundle.bundle_id,
        &bundle.zone_id,
        bundle.policy_seq,
        bundle.created_at,
        bundle.previous_bundle.as_deref(),
        &bundle.policies,
    )
    .map_err(|_| invalid("bundle hash cannot be computed"))?;
    if bundle.bundle_hash != expected {
        return Err(invalid("bundle hash does not match its signed content"));
    }
    let signature_bytes = match bundle.signature.signature.len() {
        128 => hex::decode(&bundle.signature.signature)
            .map_err(|_| invalid("owner signature is not valid hex"))?,
        88 => STANDARD
            .decode(&bundle.signature.signature)
            .map_err(|_| invalid("owner signature is not valid base64"))?,
        _ => return Err(invalid("owner signature has the wrong encoded length")),
    };
    let signature = Ed25519Signature::try_from_slice(&signature_bytes)
        .map_err(|_| invalid("owner signature is invalid"))?;
    let signing_bytes = bundle
        .signing_bytes()
        .map_err(|_| invalid("bundle signing bytes are invalid"))?;
    authority
        .verifier
        .verify(&signing_bytes, &signature)
        .map_err(|_| invalid("owner signature verification failed"))?;
    let created_at = bundle
        .created_at
        .ok_or_else(|| invalid("signed bundle creation time is required"))?;
    let valid_after_ms = u64::try_from(created_at.timestamp_millis())
        .map_err(|_| invalid("bundle creation time precedes the Unix epoch"))?;
    if valid_after_ms > now_ms {
        return Err(invalid("signed bundle creation time is in the future"));
    }
    let raw = activation
        .objects
        .get(&reference.object_id)
        .ok_or_else(|| invalid("referenced policy object is missing"))?;
    let policy: ZonePolicyObject = serde_json::from_value(raw.clone())
        .map_err(|_| invalid("zone policy object is invalid"))?;
    let normalized = serde_json::to_value(&policy)
        .map_err(|_| invalid("zone policy object cannot be normalized"))?;
    require_supported_fields(raw, &normalized, "")?;
    if policy.zone_id != bundle.zone_id || policy.header.zone_id != bundle.zone_id {
        return Err(invalid(
            "bundle, policy and object header must name the same zone",
        ));
    }
    if policy.header.schema.namespace != "fcp.core"
        || policy.header.schema.name != "ZonePolicy"
        || policy.header.schema.version != semver::Version::new(1, 0, 0)
        || policy.header.encryption_kind != ObjectEncryptionKind::Plain
    {
        return Err(invalid(
            "policy header must identify the supported plaintext ZonePolicy schema",
        ));
    }
    let created_ms = policy
        .header
        .created_at
        .checked_mul(1000)
        .ok_or_else(|| invalid("policy creation time is out of range"))?;
    if created_ms > valid_after_ms {
        return Err(invalid(
            "policy object cannot be newer than its signed bundle",
        ));
    }
    let expires_at_ms = policy
        .header
        .ttl_secs
        .map(|ttl| {
            policy
                .header
                .created_at
                .checked_add(ttl)
                .and_then(|expiry| expiry.checked_mul(1000))
                .ok_or_else(|| invalid("policy expiry is out of range"))
        })
        .transpose()?;
    if let Some(budget) = &policy.usage_budget {
        BudgetPolicyEngine::validate_policy(budget)?;
    }
    let canonical = to_deterministic_cbor(&policy)
        .map_err(|_| invalid("zone policy canonical encoding failed"))?;
    let object_hash = format!("blake3-256:{}", blake3::hash(&canonical).to_hex());
    if reference.object_hash != object_hash {
        return Err(invalid(
            "policy object does not match its signed canonical hash",
        ));
    }
    let mut fingerprint = blake3::Hasher::new_derive_key("fcp.host.signed-policy-activation.v1");
    fingerprint.update(authority.public_key_hex.as_bytes());
    fingerprint.update(authority.key_id.as_bytes());
    fingerprint.update(&signing_bytes);
    fingerprint.update(&signature_bytes);
    Ok(VerifiedPolicy {
        policy,
        fingerprint: *fingerprint.finalize().as_bytes(),
        valid_after_ms,
        expires_at_ms,
    })
}

fn require_transition(
    current: &StoredZone,
    bundle: &PolicyBundle,
    fingerprint: &[u8; 32],
) -> HostResult<()> {
    if current.accepted.contains_key(&bundle.bundle_id) {
        let reason = if current.accepted.get(&bundle.bundle_id) == Some(fingerprint) {
            "a historical bundle cannot be replayed as a new activation"
        } else {
            "an accepted bundle identity cannot be reused with different signed content"
        };
        return Err(invalid(reason));
    }
    if current.accepted.len() >= MAX_ACCEPTED_BUNDLES {
        return Err(invalid("accepted policy identity capacity is exhausted"));
    }
    match &current.current {
        Some(previous) => {
            let previous = &previous.activation.bundle;
            if bundle.policy_seq <= previous.policy_seq
                || bundle.previous_bundle.as_deref() != Some(previous.bundle_id.as_str())
                || bundle.created_at < previous.created_at
            {
                return Err(invalid(
                    "activation must increase sequence and name the exact current predecessor without reversing signed time",
                ));
            }
        }
        None if bundle.previous_bundle.is_some() => {
            return Err(invalid(
                "the initial policy cannot name an unknown predecessor",
            ));
        }
        None => {}
    }
    Ok(())
}

fn empty_snapshot(authorities: &HashMap<ZoneId, Authority>) -> Snapshot {
    Snapshot {
        schema: STORE_SCHEMA.to_owned(),
        revision: 0,
        zones: authorities
            .iter()
            .map(|(zone, authority)| {
                (
                    zone.to_string(),
                    StoredZone {
                        owner_key_id: authority.key_id.clone(),
                        owner_public_key_hex: authority.public_key_hex.clone(),
                        current: None,
                        accepted: BTreeMap::new(),
                    },
                )
            })
            .collect(),
    }
}

fn verify_snapshot(
    snapshot: &Snapshot,
    authorities: &HashMap<ZoneId, Authority>,
    now_ms: u64,
) -> HostResult<HashMap<ZoneId, VerifiedPolicy>> {
    if snapshot.schema != STORE_SCHEMA || snapshot.zones.len() != authorities.len() {
        return Err(unavailable(
            "durable policy schema or configured zone roster changed",
        ));
    }
    let mut policies = HashMap::new();
    let mut accepted_count = 0_u64;
    for (zone, authority) in authorities {
        let entry = snapshot
            .zones
            .get(zone.as_str())
            .ok_or_else(|| unavailable("durable policy zone roster changed"))?;
        if entry.owner_key_id != authority.key_id
            || entry.owner_public_key_hex != authority.public_key_hex
        {
            return Err(unavailable("durable policy owner pins changed"));
        }
        if entry.accepted.len() > MAX_ACCEPTED_BUNDLES {
            return Err(unavailable(
                "durable policy identity history exceeds capacity",
            ));
        }
        accepted_count = accepted_count
            .checked_add(
                u64::try_from(entry.accepted.len())
                    .map_err(|_| unavailable("invalid policy history size"))?,
            )
            .ok_or_else(|| unavailable("invalid policy history size"))?;
        for id in entry.accepted.keys() {
            require_identifier(id)?;
        }
        match &entry.current {
            Some(current) => {
                let activated_ms = u64::try_from(current.activated_at.timestamp_millis())
                    .map_err(|_| unavailable("durable activation time is invalid"))?;
                if current.revision == 0
                    || current.revision > snapshot.revision
                    || activated_ms > now_ms
                    || current.activation.bundle.zone_id != *zone
                {
                    return Err(unavailable(
                        "durable activation revision, zone or time is invalid",
                    ));
                }
                let policy = verify_activation(&current.activation, authority, now_ms)?;
                if activated_ms < policy.valid_after_ms
                    || entry.accepted.get(&current.activation.bundle.bundle_id)
                        != Some(&policy.fingerprint)
                {
                    return Err(unavailable(
                        "durable policy identity or activation time does not match",
                    ));
                }
                policies.insert(zone.clone(), policy);
            }
            None if !entry.accepted.is_empty() => {
                return Err(unavailable(
                    "initialized zone lost its current signed policy",
                ));
            }
            None => {}
        }
    }
    if accepted_count != snapshot.revision {
        return Err(unavailable(
            "durable activation history does not match its revision",
        ));
    }
    Ok(policies)
}

fn require_successor(current: &Snapshot, staged: &Snapshot) -> HostResult<()> {
    if current == staged {
        return Ok(());
    }
    if current.revision.checked_add(1) != Some(staged.revision)
        || current.zones.len() != staged.zones.len()
    {
        return Err(unavailable(
            "staged policy state is not the next committed revision",
        ));
    }
    let mut changes = 0;
    for (zone, previous) in &current.zones {
        let next = staged
            .zones
            .get(zone)
            .ok_or_else(|| unavailable("staged policy zone roster changed"))?;
        if next == previous {
            continue;
        }
        changes += 1;
        let active = next
            .current
            .as_ref()
            .ok_or_else(|| unavailable("staged policy removes an active zone"))?;
        let fingerprint = next
            .accepted
            .get(&active.activation.bundle.bundle_id)
            .ok_or_else(|| unavailable("staged policy is missing its accepted identity"))?;
        require_transition(previous, &active.activation.bundle, fingerprint)?;
        if next.owner_key_id != previous.owner_key_id
            || next.owner_public_key_hex != previous.owner_public_key_hex
            || active.revision != staged.revision
            || next.accepted.len() != previous.accepted.len() + 1
            || previous
                .accepted
                .iter()
                .any(|(id, hash)| next.accepted.get(id) != Some(hash))
            || previous
                .current
                .as_ref()
                .is_some_and(|old| active.activated_at < old.activated_at)
        {
            return Err(unavailable(
                "staged policy does not preserve committed trust and history",
            ));
        }
    }
    if changes != 1 {
        return Err(unavailable("staged policy must activate exactly one zone"));
    }
    Ok(())
}

fn require_json_depth(value: &Value) -> HostResult<()> {
    fn visit(value: &Value, depth: usize, remaining: &mut usize) -> HostResult<()> {
        if depth > 64 || *remaining == 0 {
            return Err(invalid(
                "policy object nesting or element count exceeds the supported limit",
            ));
        }
        *remaining -= 1;
        match value {
            Value::Object(object) => {
                for value in object.values() {
                    visit(value, depth + 1, remaining)?;
                }
            }
            Value::Array(array) => {
                for value in array {
                    visit(value, depth + 1, remaining)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut remaining = MAX_SIGNED_POLICY_BYTES;
    visit(value, 0, &mut remaining)
}

// Permit omitted default fields, but never silently discard unsupported input.
// Only the explicit optional/default fields skipped by these typed serializers
// can be present in raw input and absent from the canonical typed JSON value.
fn require_supported_fields(raw: &Value, normalized: &Value, path: &str) -> HostResult<()> {
    match (raw, normalized) {
        (Value::Object(raw), Value::Object(normalized)) => {
            for (key, value) in raw {
                let segment = key.replace('~', "~0").replace('/', "~1");
                let field = format!("{path}/{segment}");
                if let Some(expected) = normalized.get(key) {
                    require_supported_fields(value, expected, &field)?;
                } else if !(value.is_null()
                    && matches!(
                        field.as_str(),
                        "/usage_budget"
                            | "/requires_posture"
                            | "/header/ttl_secs"
                            | "/header/placement"
                            | "/header/provenance/elevation_token"
                    ))
                    && !(field == "/header/encryption_kind" && value.as_str() == Some("plain"))
                {
                    return Err(invalid("policy object contains unsupported fields"));
                }
            }
        }
        (Value::Array(raw), Value::Array(normalized)) if raw.len() == normalized.len() => {
            for (raw, normalized) in raw.iter().zip(normalized) {
                require_supported_fields(raw, normalized, path)?;
            }
        }
        _ if raw == normalized => {}
        _ => {
            return Err(invalid(
                "policy object has a noncanonical field representation",
            ));
        }
    }
    Ok(())
}

struct BoundedBytes(Vec<u8>);

impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0.len().saturating_add(bytes.len()) > MAX_SIGNED_POLICY_BYTES {
            return Err(io::Error::other("signed policy byte limit exceeded"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn bounded_json<T: Serialize>(value: &T) -> HostResult<Vec<u8>> {
    let mut output = BoundedBytes(Vec::new());
    serde_json::to_writer(&mut output, value)
        .map_err(|_| invalid("signed policy data is invalid or exceeds one MiB"))?;
    Ok(output.0)
}

fn snapshot_checksum(snapshot: &Snapshot) -> HostResult<[u8; 32]> {
    let bytes = bounded_json(snapshot)?;
    let mut hash = blake3::Hasher::new_derive_key("fcp.host.signed-policy-state.v1");
    hash.update(&bytes);
    Ok(*hash.finalize().as_bytes())
}

fn encode_snapshot(snapshot: &Snapshot) -> HostResult<Vec<u8>> {
    bounded_json(&CheckedSnapshot {
        snapshot: snapshot.clone(),
        checksum: snapshot_checksum(snapshot)?,
    })
}

fn decode_snapshot(bytes: &[u8]) -> HostResult<Snapshot> {
    let checked: CheckedSnapshot = serde_json::from_slice(bytes)
        .map_err(|_| unavailable("durable policy state is incomplete or invalid"))?;
    if snapshot_checksum(&checked.snapshot)? != checked.checksum {
        return Err(unavailable("durable policy checksum does not match"));
    }
    Ok(checked.snapshot)
}

fn require_identifier(value: &str) -> HostResult<()> {
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(invalid(
            "signed policy identifiers must contain one to 256 non-control bytes",
        ));
    }
    Ok(())
}

fn wall_time_ms() -> HostResult<u64> {
    u64::try_from(Utc::now().timestamp_millis())
        .map_err(|_| unavailable("host wall clock precedes the Unix epoch"))
}

fn invalid(reason: &str) -> HostError {
    HostError::PreflightFailed(format!("signed policy: {reason}"))
}

fn unavailable(reason: &str) -> HostError {
    HostError::Unavailable(format!("signed policy: {reason}"))
}

#[cfg(unix)]
use std::fs::{File, Metadata, OpenOptions};
#[cfg(unix)]
use std::io::{Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::path::{Component, Path};

#[cfg(unix)]
struct InspectedDirectory {
    path: PathBuf,
    metadata: Metadata,
}

#[cfg(unix)]
struct Storage {
    path: PathBuf,
    directory: File,
    ancestors: Vec<InspectedDirectory>,
    owner: u32,
    lock: File,
}

#[cfg(unix)]
impl Storage {
    fn open(path: &Path) -> HostResult<Self> {
        require_absolute(path)?;
        let mut ancestors = path.ancestors().collect::<Vec<_>>();
        ancestors.reverse();
        let mut inspected = Vec::new();
        for ancestor in ancestors {
            let metadata = std::fs::symlink_metadata(ancestor)
                .map_err(|_| unavailable("policy directory metadata is unavailable"))?;
            if !metadata.is_dir()
                || (metadata.mode() & 0o022 != 0
                    && !(metadata.uid() == 0 && metadata.mode() & 0o1000 != 0))
            {
                return Err(unavailable(
                    "policy directory ancestors must be real directories protected from other writers",
                ));
            }
            inspected.push(InspectedDirectory {
                path: ancestor.to_path_buf(),
                metadata,
            });
        }
        let parent = &inspected
            .last()
            .ok_or_else(|| unavailable("policy state directory is missing"))?
            .metadata;
        if parent.mode() & 0o077 != 0 {
            return Err(unavailable(
                "policy state requires a private owner-only directory",
            ));
        }
        let canonical = std::fs::canonicalize(path)
            .map_err(|_| unavailable("policy directory cannot be resolved"))?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&canonical)
            .map_err(|_| unavailable("policy directory cannot be opened safely"))?;
        if !same_directory(
            parent,
            &directory
                .metadata()
                .map_err(|_| unavailable("policy directory metadata is unavailable"))?,
        ) {
            return Err(unavailable("policy directory changed during resolution"));
        }
        let probe = tempfile::tempfile_in(&canonical)
            .map_err(|_| unavailable("policy directory is not writable by the host"))?;
        let owner = probe
            .metadata()
            .map_err(|_| unavailable("host filesystem identity is unavailable"))?
            .uid();
        if parent.uid() != owner
            || inspected
                .iter()
                .any(|entry| entry.metadata.uid() != owner && entry.metadata.uid() != 0)
        {
            return Err(unavailable(
                "policy directory must belong to the host and ancestors to the host or root",
            ));
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(canonical.join(LOCK_FILE))
            .map_err(|_| unavailable("policy writer lock cannot be opened safely"))?;
        require_private(
            &lock
                .metadata()
                .map_err(|_| unavailable("policy lock metadata is unavailable"))?,
            owner,
        )?;
        lock.try_lock()
            .map_err(|_| unavailable("another writer owns the policy state directory"))?;
        let storage = Self {
            path: canonical,
            directory,
            ancestors: inspected,
            owner,
            lock,
        };
        storage.recheck()?;
        Ok(storage)
    }

    fn recheck(&self) -> HostResult<()> {
        for ancestor in &self.ancestors {
            let current = std::fs::symlink_metadata(&ancestor.path)
                .map_err(|_| unavailable("policy directory disappeared"))?;
            if !same_directory(&ancestor.metadata, &current) {
                return Err(unavailable(
                    "policy directory ownership or identity changed",
                ));
            }
        }
        let named = std::fs::symlink_metadata(self.path.join(LOCK_FILE))
            .map_err(|_| unavailable("policy writer lock disappeared"))?;
        require_private(&named, self.owner)?;
        let held = self
            .lock
            .metadata()
            .map_err(|_| unavailable("policy writer lock metadata is unavailable"))?;
        if named.dev() != held.dev() || named.ino() != held.ino() {
            return Err(unavailable("policy writer lock was replaced"));
        }
        Ok(())
    }

    fn initialized(&self) -> HostResult<bool> {
        let bytes = read_private_file(&self.path.join(LOCK_FILE), self.owner)?
            .ok_or_else(|| unavailable("policy writer lock is missing"))?;
        match bytes.as_slice() {
            [] => Ok(false),
            INITIALIZED => Ok(true),
            _ => Err(unavailable("policy initialization marker is invalid")),
        }
    }

    fn mark_initialized(&self) -> HostResult<()> {
        self.recheck()?;
        let mut lock = &self.lock;
        lock.seek(SeekFrom::Start(0))
            .map_err(|_| unavailable("policy initialization marker cannot be positioned"))?;
        lock.write_all(INITIALIZED)
            .map_err(|_| unavailable("policy initialization marker cannot be written"))?;
        self.lock
            .sync_all()
            .map_err(|_| unavailable("policy initialization marker cannot be synchronized"))?;
        self.directory
            .sync_all()
            .map_err(|_| unavailable("policy state directory cannot be synchronized"))
    }

    fn read_snapshot(&self, name: &str) -> HostResult<Option<Snapshot>> {
        read_private_file(&self.path.join(name), self.owner)?
            .as_deref()
            .map(decode_snapshot)
            .transpose()
    }

    fn install_staged(&self) -> HostResult<()> {
        self.recheck()?;
        std::fs::rename(self.path.join(STAGE_FILE), self.path.join(STATE_FILE))
            .map_err(|_| unavailable("staged policy commit cannot be installed"))?;
        self.directory
            .sync_all()
            .map_err(|_| unavailable("policy state directory cannot be synchronized"))
    }

    fn require_current(&self, previous_checksum: Option<[u8; 32]>) -> HostResult<()> {
        self.recheck()?;
        let current = self.read_snapshot(STATE_FILE)?;
        match (previous_checksum, current) {
            (Some(expected), Some(current))
                if self.initialized()? && snapshot_checksum(&current)? == expected => {}
            (None, None) if !self.initialized()? => {}
            _ => {
                return Err(unavailable(
                    "committed policy state or initialization marker changed",
                ));
            }
        }
        Ok(())
    }

    fn commit(&self, bytes: &[u8], previous_checksum: Option<[u8; 32]>) -> HostResult<()> {
        self.require_current(previous_checksum)?;
        let mut staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path.join(STAGE_FILE))
            .map_err(|_| unavailable("policy stage already exists or cannot be created safely"))?;
        require_private(
            &staged
                .metadata()
                .map_err(|_| unavailable("policy stage metadata is unavailable"))?,
            self.owner,
        )?;
        staged
            .write_all(bytes)
            .map_err(|_| unavailable("policy stage cannot be written completely"))?;
        staged
            .sync_all()
            .map_err(|_| unavailable("policy stage cannot be synchronized"))?;
        self.install_staged()
    }
}

#[cfg(unix)]
fn require_absolute(path: &Path) -> HostResult<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(invalid(
            "policy paths must be absolute without parent traversal",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn same_directory(before: &Metadata, after: &Metadata) -> bool {
    after.is_dir()
        && before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.uid() == after.uid()
        && before.mode() == after.mode()
}

#[cfg(unix)]
fn require_private(metadata: &Metadata, owner: u32) -> HostResult<()> {
    if metadata.is_file()
        && metadata.nlink() == 1
        && metadata.uid() == owner
        && metadata.mode() & 0o077 == 0
    {
        Ok(())
    } else {
        Err(unavailable(
            "policy state requires private singly linked regular files owned by the host",
        ))
    }
}

#[cfg(unix)]
fn read_private_file(path: &Path, owner: u32) -> HostResult<Option<Vec<u8>>> {
    let before = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unavailable("policy file metadata is unavailable")),
    };
    require_private(&before, owner)?;
    if before.len() > MAX_SIGNED_POLICY_BYTES as u64 {
        return Err(unavailable("policy file exceeds one MiB"));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| unavailable("policy file cannot be opened safely"))?;
    let after = file
        .metadata()
        .map_err(|_| unavailable("policy file metadata is unavailable"))?;
    require_private(&after, owner)?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || after.len() > MAX_SIGNED_POLICY_BYTES as u64
    {
        return Err(unavailable("policy file changed during validation"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SIGNED_POLICY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable("policy file cannot be read completely"))?;
    if bytes.len() > MAX_SIGNED_POLICY_BYTES {
        return Err(unavailable("policy file exceeds one MiB"));
    }
    Ok(Some(bytes))
}

#[cfg(all(test, unix))]
#[path = "signed_policy/tests.rs"]
pub(crate) mod tests;
