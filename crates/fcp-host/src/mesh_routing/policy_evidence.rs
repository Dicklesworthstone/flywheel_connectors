//! Live comparisons of the current state written by `fwc policy bundle apply`.
//! Each node verifies its own copy against an independently pinned zone owner.
//! Only a challenge response travels between authorized peers. This measures
//! bundle custody, independently of the host's policy enforcement settings.

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use fcp_async_core::channel::oneshot;
use fcp_core::{PolicyBundle, TailscaleNodeId, ZoneId, compute_policy_bundle_hash};
use fcp_crypto::{Ed25519Signature, Ed25519VerifyingKey};
use fcp_mesh::invoke_route::{MeshForwardBody, MeshForwardEnvelope, MeshPeerDirectory};
use futures_util::{StreamExt, lock::Mutex, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};

use super::MeshRouter;
use crate::connector_state_recovery::within_recovery_budget;
use crate::{HostError, HostResult};

/// Operator-owned JSON containing zone owner pins, state paths and peer ACLs.
pub const MESH_POLICY_FILE_ENV: &str = "FCP_HOST_MESH_POLICY_FILE";
const MAX_CONFIG: usize = 256 * 1024;
const MAX_STATE: usize = 1024 * 1024;
const MAX_WIRE: usize = 1024;
const READ_OR_PEER_BUDGET: Duration = Duration::from_secs(2);
const TOTAL_BUDGET: Duration = Duration::from_secs(10);

/// Authenticated evidence for one selected zone, free of peer and policy IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyDistributionObservation {
    /// Remote identities with the same verified, signed bundle as this host.
    pub matching_peers: usize,
    /// This host plus distinct authenticated peer answers, including mismatches.
    pub node_count: usize,
    /// Every configured peer returned a conclusive answer.
    pub complete: bool,
    /// Age of the owner's signed creation time. Older bundles may omit it.
    pub owner_signature_age_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    zones: Vec<ZoneConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ZoneConfig {
    zone_id: ZoneId,
    owner_key_id: String,
    owner_public_key_hex: String,
    state_file: PathBuf,
    peers: Vec<TailscaleNodeId>,
}

struct Authority {
    config: ZoneConfig,
    owner: Ed25519VerifyingKey,
}

// Read only the current snapshot. Retained previous bundles or audit entries
// cannot provide evidence that a peer holds the current version.
#[derive(Deserialize)]
struct State {
    format: String,
    schema_version: String,
    zone_id: ZoneId,
    current: Applied,
}

#[derive(Deserialize)]
struct Applied {
    bundle: PolicyBundle,
    applied_at: DateTime<Utc>,
}

#[derive(PartialEq, Eq)]
struct Verified {
    fingerprint: [u8; 32],
    created_at: Option<DateTime<Utc>>,
    applied_at: DateTime<Utc>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    zone_id: ZoneId,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    version: u8,
    commitment: [u8; 32],
}

impl Verified {
    fn proof(&self, origin: &TailscaleNodeId, target: &TailscaleNodeId, nonce: &str) -> Proof {
        // The query contains no expected digest for a peer to echo. Bind both
        // identities so a second peer cannot reuse the first peer's response.
        let mut digest = blake3::Hasher::new_keyed(&self.fingerprint);
        digest.update(b"FCP-MESH-POLICY-PROOF-V1");
        for field in [origin.as_str(), target.as_str(), nonce] {
            digest.update(&u64::try_from(field.len()).unwrap_or(u64::MAX).to_le_bytes());
            digest.update(field.as_bytes());
        }
        Proof {
            version: 1,
            commitment: *digest.finalize().as_bytes(),
        }
    }
}

fn read_file(path: &Path, limit: usize) -> Option<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    let maximum = u64::try_from(limit).ok()?;
    if !metadata.is_file() || metadata.len() > maximum {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(maximum + 1).read_to_end(&mut bytes).ok()?;
    (u64::try_from(bytes.len()).ok()? == metadata.len()).then_some(bytes)
}

impl Authority {
    fn read_current(&self) -> Option<Verified> {
        let bytes = read_file(&self.config.state_file, MAX_STATE)?;
        let state: State = serde_json::from_slice(&bytes).ok()?;
        let Applied { bundle, applied_at } = state.current;
        if state.format != "fcp-policy-bundle-state"
            || state.schema_version != "1.0.0"
            || state.zone_id != self.config.zone_id
            || bundle.zone_id != self.config.zone_id
            || bundle.signature.key_id != self.config.owner_key_id
            || applied_at > Utc::now()
            || bundle
                .created_at
                .is_some_and(|created| created > applied_at)
        {
            return None;
        }
        bundle.validate().ok()?;
        let mut ids = HashSet::new();
        if bundle
            .policies
            .iter()
            .any(|entry| !ids.insert(&entry.object_id))
            || compute_policy_bundle_hash(
                &bundle.bundle_id,
                &bundle.zone_id,
                bundle.policy_seq,
                bundle.created_at,
                bundle.previous_bundle.as_deref(),
                &bundle.policies,
            )
            .ok()?
                != bundle.bundle_hash
        {
            return None;
        }
        let encoded = &bundle.signature.signature;
        let raw = match encoded.len() {
            88 => STANDARD.decode(encoded).ok()?,
            128 => hex::decode(encoded).ok()?,
            _ => return None,
        };
        let signature = Ed25519Signature::try_from_slice(&raw).ok()?;
        let signed = bundle.signing_bytes().ok()?;
        self.owner.verify(&signed, &signature).ok()?;
        // The v1 transcript omits the operator's key label. Bind it as well
        // as the actual pinned key and the authenticated bytes.
        let mut digest = blake3::Hasher::new_derive_key("fcp.mesh.policy.bundle.v1");
        digest.update(&self.owner.to_bytes());
        digest.update(&signature.to_bytes());
        digest.update(blake3::hash(&signed).as_bytes());
        digest.update(self.config.owner_key_id.as_bytes());
        Some(Verified {
            fingerprint: *digest.finalize().as_bytes(),
            created_at: bundle.created_at,
            applied_at,
        })
    }
}

struct ReadJob {
    authority: Arc<Authority>,
    started: Instant,
    reply: oneshot::Sender<Option<Verified>>,
}

/// Immutable startup authority, with bounded off-executor file and signature reads.
pub struct PolicyEvidence {
    zones: HashMap<ZoneId, Arc<Authority>>,
    reader: mpsc::SyncSender<ReadJob>,
    observation: Mutex<()>,
}

impl PolicyEvidence {
    /// Load optional per-zone owner trust and bilateral disclosure ACLs.
    ///
    /// # Errors
    /// Rejects unreadable or invalid configured sources and worker failures.
    pub fn from_env() -> HostResult<Option<Self>> {
        std::env::var_os(MESH_POLICY_FILE_ENV)
            .map(|path| Self::from_file(Path::new(&path)))
            .transpose()
    }

    /// Load fixed owner pins and paths. Applied states are opened on demand.
    ///
    /// # Errors
    /// Rejects malformed, duplicate or oversized registrations and invalid keys.
    pub fn from_file(path: &Path) -> HostResult<Self> {
        let invalid =
            || HostError::InvalidFilter(format!("invalid {MESH_POLICY_FILE_ENV} configuration"));
        let bytes = read_file(path, MAX_CONFIG).ok_or_else(invalid)?;
        let config: Config = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        let mut zones = HashMap::new();
        if !(1..=128).contains(&config.zones.len()) {
            return Err(invalid());
        }
        for entry in config.zones {
            if entry.owner_key_id.trim().is_empty()
                || entry.owner_key_id.trim() != entry.owner_key_id
                || !entry.state_file.is_absolute()
                || !(1..=32).contains(&entry.peers.len())
                || entry.peers.iter().collect::<HashSet<_>>().len() != entry.peers.len()
                || zones.contains_key(&entry.zone_id)
            {
                return Err(invalid());
            }
            let mut bytes = [0; 32];
            hex::decode_to_slice(&entry.owner_public_key_hex, &mut bytes).map_err(|_| invalid())?;
            let owner = Ed25519VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
            zones.insert(
                entry.zone_id.clone(),
                Arc::new(Authority {
                    config: entry,
                    owner,
                }),
            );
        }
        // Dropping or timing out a request cannot create unbounded pending I/O.
        // The worker exits when its router and all producers are dropped.
        let (reader, jobs) = mpsc::sync_channel::<ReadJob>(8);
        std::thread::Builder::new()
            .name("fcp-policy-evidence".to_owned())
            .spawn(move || {
                while let Ok(job) = jobs.recv() {
                    if job.started.elapsed() < READ_OR_PEER_BUDGET {
                        let _ = job.reply.send(job.authority.read_current());
                    }
                }
            })
            .map_err(|_| HostError::Unavailable("policy evidence worker unavailable".into()))?;
        Ok(Self {
            zones,
            reader,
            observation: Mutex::new(()),
        })
    }

    async fn read(&self, authority: &Arc<Authority>) -> Option<Verified> {
        let started = Instant::now();
        let (reply, rx) = oneshot::channel();
        self.reader
            .try_send(ReadJob {
                authority: Arc::clone(authority),
                started,
                reply,
            })
            .ok()?;
        within_recovery_budget(started, READ_OR_PEER_BUDGET, rx)
            .await
            .ok()?
            .ok()?
    }
}

impl MeshRouter {
    fn policy_directory(&self) -> Option<Arc<MeshPeerDirectory>> {
        let directory = self.trusted_directory().ok()?;
        let mut keys = HashSet::from([self.local_inventory_verifying_key()]);
        let mut endpoints = HashSet::new();
        for peer in directory.peers() {
            if !keys.insert(peer.verifying_key.to_bytes()) || !endpoints.insert(&peer.endpoint) {
                return None;
            }
        }
        Some(directory)
    }

    /// Answer an authenticated request after inbound nonce admission.
    ///
    /// # Errors
    /// Refuses unconfigured peers, mismatched messages, revoked membership,
    /// unavailable state or invalid owner evidence without disclosing contents.
    pub async fn policy_bundle_status_for_peer(
        &self,
        envelope: &MeshForwardEnvelope,
        request_json: &str,
    ) -> HostResult<String> {
        let denied = || HostError::PreflightFailed("policy evidence unavailable".into());
        if request_json.len() > MAX_WIRE
            || !matches!(
                &envelope.body,
                MeshForwardBody::PolicyBundleStatus { request_json: signed } if signed == request_json
            )
        {
            return Err(denied());
        }
        let directory = self.policy_directory().ok_or_else(denied)?;
        let peer = self.state_transfer_origin(envelope).map_err(|_| denied())?;
        let request: Request = serde_json::from_str(request_json).map_err(|_| denied())?;
        let evidence = self.policy_evidence.as_ref().ok_or_else(denied)?;
        let authority = evidence.zones.get(&request.zone_id).ok_or_else(denied)?;
        if request.version != 1 || !authority.config.peers.contains(&envelope.origin_node) {
            return Err(denied());
        }
        let verified = evidence.read(authority).await.ok_or_else(denied)?;
        self.check_state_transfer_peer(&peer)
            .map_err(|_| denied())?;
        self.ensure_current_directory(&directory)
            .map_err(|_| denied())?;
        serde_json::to_string(&verified.proof(
            &envelope.origin_node,
            self.local_node(),
            &envelope.nonce,
        ))
        .map_err(|_| denied())
    }

    /// Compare live per-peer challenges with this host's verified current state.
    /// Returns no measurement if membership or local policy changes during collection.
    pub async fn observe_policy_distribution(
        &self,
        zone: &ZoneId,
    ) -> Option<PolicyDistributionObservation> {
        let started = Instant::now();
        let evidence = self.policy_evidence.as_ref()?;
        let _guard = evidence.observation.try_lock()?;
        let authority = evidence.zones.get(zone)?;
        let directory = self.policy_directory()?;
        let collect = async {
            let local = evidence.read(authority).await?;
            let request = serde_json::to_string(&Request {
                version: 1,
                zone_id: zone.clone(),
            })
            .ok()?;
            let mut result = PolicyDistributionObservation {
                matching_peers: 0,
                node_count: 1,
                complete: true,
                owner_signature_age_seconds: None,
            };
            for batch in authority.config.peers.chunks(8) {
                let mut probes = FuturesUnordered::new();
                for node in batch {
                    probes.push(self.compare_policy(&directory, node, &request, &local));
                }
                while let Some(outcome) = probes.next().await {
                    match outcome {
                        Some(matched) => {
                            result.node_count += 1;
                            result.matching_peers += usize::from(matched);
                        }
                        None => result.complete = false,
                    }
                }
            }
            if evidence.read(authority).await? != local {
                return None;
            }
            self.ensure_current_directory(&directory).ok()?;
            result.owner_signature_age_seconds = local.created_at.map(|created| {
                u64::try_from((Utc::now() - created).num_seconds()).unwrap_or(u64::MAX)
            });
            Some(result)
        };
        within_recovery_budget(started, TOTAL_BUDGET, collect)
            .await
            .ok()?
    }

    async fn compare_policy(
        &self,
        directory: &Arc<MeshPeerDirectory>,
        node: &TailscaleNodeId,
        request: &str,
        local: &Verified,
    ) -> Option<bool> {
        self.ensure_current_directory(directory).ok()?;
        let peer = self.state_transfer_peer(node).ok()?;
        if !Arc::ptr_eq(directory, peer.snapshot.directory()) {
            return None;
        }
        let body = MeshForwardBody::PolicyBundleStatus {
            request_json: request.to_owned(),
        };
        let call = self.forward_to_snapshot(node, body, &peer.snapshot);
        let reply = within_recovery_budget(Instant::now(), READ_OR_PEER_BUDGET, call)
            .await
            .ok()?
            .ok()?;
        self.check_state_transfer_peer(&peer).ok()?;
        if reply.status != 200 || reply.body_json.len() > MAX_WIRE {
            return None;
        }
        // forward_to_snapshot already authenticated the responder, origin,
        // reply body and exact request nonce under this peer incarnation.
        let proof: Proof = serde_json::from_str(&reply.body_json).ok()?;
        let expected = local.proof(self.local_node(), node, &reply.request_nonce);
        (proof.version == 1).then_some(proof.commitment == expected.commitment)
    }
}

#[cfg(test)]
mod tests;
