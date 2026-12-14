//! Read externally co-signed audit checkpoints against the live host journal.
//! The operator pins the epoch and eligible remote identities at startup.
//! Checkpoint files supply signatures only. No request or checkpoint can
//! expand the roster, replace a pin, select a path or supply the host clock.

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fcp_async_core::channel::oneshot;
use fcp_audit::{ChainHead, FreshnessLevel};
use fcp_core::{QuorumPurpose, TailscaleNodeId, ZoneId, required_quorum};
use fcp_crypto::{Ed25519Signature, Ed25519VerifyingKey};
use fcp_mesh::invoke_route::MeshPeerDirectory;
use serde::Deserialize;

use super::{MeshRouter, unix_now_ms};
use crate::{HostError, HostResult, InvokeAuditChain, InvokeAuditChainStatusSnapshot};

/// Trusted startup configuration for signed remote audit checkpoint feeds.
pub const MESH_AUDIT_FILE_ENV: &str = "FCP_HOST_MESH_AUDIT_FILE";

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_HEAD_BYTES: u64 = 64 * 1024;
const READER_LIMIT: usize = 4;
const READ_BUDGET: Duration = Duration::from_secs(2);

/// Epoch syntax shared by the checkpoint producer and the host's trust file.
#[must_use]
pub fn valid_checkpoint_epoch(epoch: &str) -> bool {
    (1..=128).contains(&epoch.len())
        && epoch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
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
    epoch_id: String,
    head_file: Option<PathBuf>,
    attestation_dir: Option<PathBuf>,
    signer_count: Option<u32>,
    signers: Vec<Signer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signer {
    node_id: TailscaleNodeId,
    public_key_hex: String,
}

enum Feed {
    Assembled(PathBuf),
    Detached { directory: PathBuf, count: u32 },
}

struct Authority {
    zone: ZoneId,
    epoch: String,
    feed: Feed,
    keys: HashMap<String, (TailscaleNodeId, Ed25519VerifyingKey)>,
}

/// Zone-specific trust settings. Signed heads are sampled afresh on every read.
pub struct AuditEvidence {
    zones: HashMap<String, Arc<Authority>>,
    readers: AtomicUsize,
}

fn invalid(reason: &str) -> HostError {
    HostError::InvalidFilter(format!("{MESH_AUDIT_FILE_ENV}: {reason}"))
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, max: u64) -> HostResult<T> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|_| invalid("cannot open file"))?;
    let metadata = file.metadata().map_err(|_| invalid("cannot stat file"))?;
    if !metadata.is_file() || metadata.len() > max {
        return Err(invalid("expected a bounded regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid("cannot read file"))?;
    if u64::try_from(bytes.len()).ok() != Some(metadata.len()) {
        return Err(invalid("file length changed while reading"));
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid("malformed JSON document"))
}

impl AuditEvidence {
    /// Load only the independent trust configuration at startup.
    ///
    /// # Errors
    /// Fails startup when the variable is set but the configuration is invalid.
    pub fn from_env() -> HostResult<Option<Self>> {
        std::env::var_os(MESH_AUDIT_FILE_ENV)
            .map(|path| Self::from_file(Path::new(&path)))
            .transpose()
    }

    /// Load a local, operator-controlled set of eligible signer identities.
    ///
    /// # Errors
    /// Rejects malformed, duplicate, unbounded or ambiguous authority.
    pub fn from_file(path: &Path) -> HostResult<Self> {
        let config: Config = read_json(path, MAX_CONFIG_BYTES)?;
        if !(1..=64).contains(&config.zones.len()) {
            return Err(invalid("expected 1 to 64 zones"));
        }
        let mut zones = HashMap::new();
        for config in config.zones {
            if !valid_checkpoint_epoch(&config.epoch_id)
                || !(2..=64).contains(&config.signers.len())
            {
                return Err(invalid("expected epoch and 2 to 64 signers"));
            }
            let feed = match (
                config.head_file,
                config.attestation_dir,
                config.signer_count,
            ) {
                (Some(path), None, None) if path.is_absolute() => Feed::Assembled(path),
                (None, Some(directory), selected) if directory.is_absolute() => {
                    let n = u32::try_from(config.signers.len())
                        .map_err(|_| invalid("committee size"))?;
                    let count = selected.unwrap_or(n);
                    let required = required_quorum(
                        n,
                        (n - 1) / 3,
                        QuorumPurpose::AuditHead.default_risk_tier(),
                    );
                    if !(required.max(2)..=n).contains(&count) {
                        return Err(invalid("invalid detached witness threshold"));
                    }
                    Feed::Detached { directory, count }
                }
                _ => {
                    return Err(invalid(
                        "select one absolute head_file or attestation_dir with optional signer_count",
                    ));
                }
            };
            let mut nodes = HashSet::new();
            let mut keys = HashMap::new();
            for signer in config.signers {
                let mut bytes = [0_u8; 32];
                hex::decode_to_slice(&signer.public_key_hex, &mut bytes)
                    .map_err(|_| invalid("invalid signer key encoding"))?;
                let key = Ed25519VerifyingKey::from_bytes(&bytes)
                    .map_err(|_| invalid("invalid Ed25519 signer key"))?;
                if !nodes.insert(signer.node_id.clone())
                    || keys
                        .insert(key.key_id().to_hex(), (signer.node_id, key))
                        .is_some()
                {
                    return Err(invalid("duplicate signer node or key"));
                }
            }
            let authority = Authority {
                zone: config.zone_id,
                epoch: config.epoch_id,
                feed,
                keys,
            };
            if zones
                .insert(authority.zone.to_string(), Arc::new(authority))
                .is_some()
            {
                return Err(invalid("duplicate audit zone"));
            }
        }
        Ok(Self {
            zones,
            readers: AtomicUsize::new(0),
        })
    }

    // A stuck filesystem must not block the executor or create an unbounded
    // queue of workers. The worker owns its slot even if the request times out.
    async fn sample(
        self: &Arc<Self>,
        authority: Arc<Authority>,
        tip: (u64, String),
    ) -> Option<ChainHead> {
        let started = Instant::now();
        self.readers
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < READER_LIMIT).then_some(n + 1)
            })
            .ok()?;
        let slot = ReaderSlot(Arc::clone(self));
        let (sender, receiver) = oneshot::channel();
        std::thread::Builder::new()
            .name("fcp-audit-checkpoint".into())
            .spawn(move || {
                let result = authority.read_verified_head(Some(tip));
                drop(slot);
                let _ = sender.send(result);
            })
            .ok()?;
        let remaining = READ_BUDGET.checked_sub(started.elapsed())?;
        let result = fcp_async_core::time::timeout(remaining, receiver)
            .await
            .ok()?
            .ok()?;
        result.filter(|_| started.elapsed() < READ_BUDGET)
    }
}

struct ReaderSlot(Arc<AuditEvidence>);

impl Drop for ReaderSlot {
    fn drop(&mut self) {
        self.0.readers.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Authority {
    fn matches_directory(&self, directory: &MeshPeerDirectory, local: [u8; 32]) -> bool {
        let mut keys = HashSet::from([local]);
        let mut endpoints = HashSet::new();
        for peer in directory.peers() {
            if !keys.insert(peer.verifying_key.to_bytes()) || !endpoints.insert(&peer.endpoint) {
                return false;
            }
        }
        self.keys.values().all(|(node, key)| {
            node != directory.local_node()
                && directory
                    .peer(node)
                    .is_some_and(|peer| peer.verifying_key.to_bytes() == key.to_bytes())
        })
    }

    // Never enumerate the directory or trust a file to select the tip,
    // roster, threshold or issuer. During publication different witnesses
    // can temporarily be on different tips. Only count exact matches.
    fn collect_detached(
        &self,
        directory: &Path,
        count: u32,
        (head_seq, head_entry): (u64, String),
    ) -> Option<ChainHead> {
        let n = u32::try_from(self.keys.len()).ok()?;
        let mut head = ChainHead {
            zone_id: self.zone.to_string(),
            head_seq,
            head_entry,
            epoch_id: self.epoch.clone(),
            coverage: f64::from(count) / f64::from(n),
            signature_count: count,
            signatures: Vec::new(),
        };
        let transcript = head.signing_bytes();
        let mut roster: Vec<_> = self.keys.iter().collect();
        roster.sort_unstable_by_key(|(kid, _)| *kid);
        for (kid, (_, key)) in roster {
            let path = directory.join(format!("{kid}.json"));
            let Ok(part) = read_json::<fcp_audit::HeadSignature>(&path, 4096) else {
                continue;
            };
            if &part.issuer_kid != kid {
                continue;
            }
            let Ok(signature) = Ed25519Signature::try_from_slice(&part.signature) else {
                continue;
            };
            if key.verify(&transcript, &signature).is_ok() {
                head.signatures.push(part);
                if head.signature_count_consistent() {
                    return Some(head);
                }
            }
        }
        None
    }

    fn read_verified_head(&self, tip: Option<(u64, String)>) -> Option<ChainHead> {
        let head: ChainHead = match &self.feed {
            Feed::Assembled(path) => read_json(path, MAX_HEAD_BYTES).ok()?,
            Feed::Detached { directory, count } => {
                self.collect_detached(directory, *count, tip?)?
            }
        };
        // Count all eligible signers in this zone, including offline peers.
        // A missing peer or key rotation never lowers the quorum threshold.
        let n = u32::try_from(self.keys.len()).ok()?;
        let required =
            required_quorum(n, (n - 1) / 3, QuorumPurpose::AuditHead.default_risk_tier());
        let coverage = f64::from(head.signature_count) / f64::from(n);
        if head.zone_id != self.zone.as_str()
            || head.epoch_id != self.epoch
            || !(required.max(2)..=n).contains(&head.signature_count)
            || head.coverage.to_bits() != coverage.to_bits()
            || !head.has_quorum()
            || !head
                .signatures
                .iter()
                .all(|sig| self.keys.contains_key(&sig.issuer_kid))
            || !head
                .signatures
                .windows(2)
                .all(|pair| pair[0].issuer_kid < pair[1].issuer_kid)
        {
            return None;
        }
        head.verify_signatures(&|kid| self.keys.get(&kid.to_hex()).map(|(_, key)| key.clone()))
            .ok()?;
        Some(head)
    }
}

impl MeshRouter {
    /// Check the live journal and independent signed checkpoint for one zone.
    /// Measures age with the host clock after the file and signature checks.
    /// Missing evidence preserves the local chain status with zero quorum.
    pub async fn audit_status(
        &self,
        chain: &InvokeAuditChain,
        zone: &str,
        max_age_seconds: u64,
    ) -> InvokeAuditChainStatusSnapshot {
        let local = || chain.status_for_zone(zone, unix_now_ms() / 1000, max_age_seconds);
        let Some(evidence) = &self.audit_evidence else {
            return local();
        };
        let Some(authority) = evidence.zones.get(zone) else {
            return local();
        };
        let current = local();
        let Some(tip) = current.head_seq.zip(current.head_entry) else {
            return local();
        };
        let directory = self.directory();
        let verified =
            if authority.matches_directory(&directory, self.local_inventory_verifying_key()) {
                evidence.sample(Arc::clone(authority), tip).await
            } else {
                None
            };
        let now = unix_now_ms() / 1000;
        let mut status = chain.status_for_zone(zone, now, max_age_seconds);
        status
            .warnings
            .retain(|warning| !warning.contains("quorum-signed checkpoint telemetry"));
        let snapshot = &mut status.live_quorum_checkpoint_snapshot;
        snapshot.reason_code = "audit-checkpoint-unavailable".into();
        snapshot.detail =
            "No verified checkpoint matches the current membership and durable tip.".into();
        let Some((head, age)) = verified.zip(
            status
                .last_observed_at
                .and_then(|time| now.checked_sub(time)),
        ) else {
            return status;
        };
        if !status.durability.durable
            || !status.durability.writable
            || status.durability.unavailable_reason.is_some()
            || status.head_seq != Some(head.head_seq)
            || status.head_entry.as_ref() != Some(&head.head_entry)
            || self.ensure_current_directory(&directory).is_err()
        {
            return status;
        }
        status.status = if age <= max_age_seconds {
            FreshnessLevel::Fresh
        } else {
            FreshnessLevel::Stale
        };
        status.last_quorum_height = Some(head.head_seq);
        status.quorum_freshness_secs = Some(age);
        status.quorum_rotation_epoch = Some(head.epoch_id);
        status.quorum_signed_checkpoints = 1;
        status.quorum_signers = u64::from(head.signature_count);
        status.quorum_signer_ids = head
            .signatures
            .into_iter()
            .map(|sig| sig.issuer_kid)
            .collect();
        snapshot.available = true;
        snapshot.reason_code = "audit-checkpoint-verified".into();
        snapshot.detail =
            "Independent mesh signers authenticated this exact durable audit tip.".into();
        status
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use fcp_audit::HeadSignature;
    use fcp_crypto::Ed25519SigningKey;
    use serde_json::{Value, json};

    use super::*;
    use crate::mesh_routing::MeshRoutingSettings;
    use crate::{InvokeAuditContext, InvokePhase};

    fn key(seed: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_bytes(&[seed; 32]).unwrap()
    }

    fn config(head: &Path, n: u8) -> Value {
        let signers: Vec<_> = (1..=n)
            .map(|seed| {
                json!({
                    "node_id": format!("peer-{seed}"),
                    "public_key_hex": hex::encode(key(seed).verifying_key().to_bytes()),
                })
            })
            .collect();
        json!({"zones":[{
            "zone_id":"z:work", "epoch_id":"epoch-1", "head_file":head, "signers":signers
        }]})
    }

    fn save(path: &Path, value: &impl serde::Serialize) {
        fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
    }

    fn head(id: &str, seq: u64) -> ChainHead {
        ChainHead {
            zone_id: "z:work".into(),
            epoch_id: "epoch-1".into(),
            head_seq: seq,
            head_entry: id.to_owned(),
            signatures: Vec::new(),
            signature_count: 0,
            coverage: 1.0,
        }
    }

    fn sign(mut head: ChainHead, seeds: &[u8]) -> ChainHead {
        head.signature_count = u32::try_from(seeds.len()).unwrap();
        let transcript = head.signing_bytes();
        head.signatures = seeds
            .iter()
            .map(|&seed| {
                let key = key(seed);
                HeadSignature {
                    issuer_kid: key.key_id().to_hex(),
                    signature: key.sign(&transcript).to_bytes().to_vec(),
                }
            })
            .collect();
        head.signatures
            .sort_by(|a, b| a.issuer_kid.cmp(&b.issuer_kid));
        head
    }

    fn router(temp: &Path, second_key: u8, second_port: u16) -> MeshRouter {
        let cfg = temp.join("config.json");
        save(&cfg, &config(&temp.join("head.json"), 2));
        let peers = json!([
            {"node_id":"peer-1", "endpoint":"http://127.0.0.1:1",
             "public_key_hex":hex::encode(key(1).verifying_key().to_bytes())},
            {"node_id":"peer-2", "endpoint":format!("http://127.0.0.1:{second_port}"),
             "public_key_hex":hex::encode(key(second_key).verifying_key().to_bytes())}
        ]);
        let mut router = MeshRouter::new(MeshRoutingSettings {
            node_id: TailscaleNodeId::new("observer"),
            signing_key: key(3),
            peers_json: peers.to_string(),
            forward_timeout: Duration::from_secs(2),
        })
        .unwrap();
        router.audit_evidence = Some(Arc::new(AuditEvidence::from_file(&cfg).unwrap()));
        router
    }

    fn append(chain: &InvokeAuditChain, observed_at: u64) -> ChainHead {
        let entry = chain
            .append(
                &InvokeAuditContext {
                    zone_id: "z:work".into(),
                    actor: "agent:test".into(),
                    connector_id: "github".into(),
                    operation: "list_repos".into(),
                    operation_id: "op".into(),
                    correlation_id: Some("correlation".into()),
                    occurred_at: observed_at,
                },
                InvokePhase::PreflightAllow,
            )
            .unwrap();
        sign(head(&entry.id, entry.seq), &[1, 2])
    }

    fn assert_unavailable(status: &InvokeAuditChainStatusSnapshot) {
        assert!(!status.live_quorum_checkpoint_snapshot.available);
        assert_ne!(status.status, FreshnessLevel::Fresh);
        assert_eq!(status.quorum_signed_checkpoints, 0);
        assert_eq!(status.quorum_signers, 0);
        assert!(status.quorum_signer_ids.is_empty());
        assert!(status.quorum_freshness_secs.is_none());
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test]
    async fn live_verified_checkpoint_tracks_durable_tip_and_host_time() {
        let temp = tempfile::tempdir().unwrap();
        let observer = router(temp.path(), 2, 2);
        let path = temp.path().join("head.json");
        let journal = temp.path().join("journal");
        let chain = InvokeAuditChain::open_with_journal(&journal).unwrap();
        let now = unix_now_ms() / 1000;
        let old = append(&chain, now - 120);
        assert_unavailable(&observer.audit_status(&chain, "z:work", 60).await);
        save(&path, &old);
        let stale = observer.audit_status(&chain, "z:work", 60).await;
        assert_eq!(stale.status, FreshnessLevel::Stale);
        assert!(stale.live_quorum_checkpoint_snapshot.available);
        assert!(stale.quorum_freshness_secs.unwrap() >= 120);
        let new = append(&chain, now);
        assert_unavailable(&observer.audit_status(&chain, "z:work", 60).await);
        save(&path, &new);
        drop(chain);
        let recovered = InvokeAuditChain::open_with_journal(&journal).unwrap();
        let fresh = observer.audit_status(&recovered, "z:work", 60).await;
        assert_eq!(fresh.status, FreshnessLevel::Fresh);
        assert!(fresh.live_quorum_checkpoint_snapshot.available);
        assert_eq!(fresh.last_quorum_height, Some(new.head_seq));
        assert_eq!(fresh.quorum_signers, 2);
        assert_eq!(fresh.quorum_signer_ids.len(), 2);
        assert_eq!(fresh.quorum_signed_checkpoints, 1);
        assert_eq!(fresh.quorum_rotation_epoch.as_deref(), Some("epoch-1"));
        assert_unavailable(&observer.audit_status(&recovered, "z:private", 60).await);
        for other in [
            router(temp.path(), 1, 2),
            router(temp.path(), 2, 1),
            router(temp.path(), 3, 2),
            router(temp.path(), 4, 2),
        ] {
            assert_unavailable(&other.audit_status(&recovered, "z:work", 60).await);
        }
        let fork = sign(head("other", new.head_seq), &[1, 2]);
        save(&path, &fork);
        assert_unavailable(&observer.audit_status(&recovered, "z:work", 60).await);
        let future = append(&recovered, now + 3600);
        save(&path, &future);
        assert_unavailable(&observer.audit_status(&recovered, "z:work", 60).await);
    }

    #[fcp_async_core::runtime::test]
    async fn checkpoint_cannot_upgrade_ephemeral_storage() {
        let temp = tempfile::tempdir().unwrap();
        let observer = router(temp.path(), 2, 2);
        let chain = InvokeAuditChain::new();
        let signed = append(&chain, unix_now_ms() / 1000);
        save(&temp.path().join("head.json"), &signed);
        assert_unavailable(&observer.audit_status(&chain, "z:work", 60).await);
    }

    #[test]
    fn quorum_counts_distinct_pinned_signers_and_requires_exact_signed_coverage() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("head.json");
        let cfg = temp.path().join("config.json");
        save(&cfg, &config(&path, 4));
        let evidence = AuditEvidence::from_file(&cfg).unwrap();
        let zone = &evidence.zones["z:work"];
        let mut candidate = head("test", 5);
        candidate.coverage = 0.75;
        let valid = sign(candidate.clone(), &[1, 2, 4]);
        save(&path, &valid);
        assert_eq!(zone.read_verified_head(None), Some(valid.clone()));
        let mut short = candidate.clone();
        short.coverage = 0.5;
        for bad in [
            sign(short, &[1, 2]),
            sign(candidate.clone(), &[1, 2, 2]),
            sign(candidate.clone(), &[1, 2, 5]),
            sign(
                ChainHead {
                    zone_id: "z:private".into(),
                    ..candidate.clone()
                },
                &[1, 2, 4],
            ),
            sign(
                ChainHead {
                    epoch_id: "epoch-0".into(),
                    ..candidate.clone()
                },
                &[1, 2, 4],
            ),
            sign(
                ChainHead {
                    coverage: 1.0,
                    ..candidate
                },
                &[1, 2, 4],
            ),
            ChainHead {
                signature_count: 4,
                coverage: 1.0,
                ..valid.clone()
            },
            ChainHead {
                head_seq: 6,
                ..valid.clone()
            },
        ] {
            save(&path, &bad);
            assert!(zone.read_verified_head(None).is_none());
        }
        let mut unordered = valid;
        unordered.signatures.reverse();
        save(&path, &unordered);
        assert!(zone.read_verified_head(None).is_none());
        fs::write(&path, vec![0; usize::try_from(MAX_HEAD_BYTES + 1).unwrap()]).unwrap();
        assert!(zone.read_verified_head(None).is_none());
    }

    #[test]
    fn detached_assembly_requires_a_common_tip_and_a_pinned_threshold() {
        let temp = tempfile::tempdir().unwrap();
        let cfg = temp.path().join("config.json");
        let mut doc = config(&temp.path().join("head.json"), 4);
        let zone = &mut doc["zones"][0];
        zone.as_object_mut().unwrap().remove("head_file");
        zone["attestation_dir"] = json!(temp.path());
        zone["signer_count"] = json!(3);
        save(&cfg, &doc);
        let evidence = AuditEvidence::from_file(&cfg).unwrap();
        let authority = &evidence.zones["z:work"];
        let candidate = |id| ChainHead {
            coverage: 0.75,
            ..head(id, 5)
        };
        let valid = sign(candidate("current"), &[1, 2, 4]);
        let previous = sign(candidate("previous"), &[1, 2, 4]);
        let file = |part: &HeadSignature| temp.path().join(format!("{}.json", part.issuer_kid));
        let read = || authority.read_verified_head(Some((5, "current".into())));
        for part in &previous.signatures {
            save(&file(part), part);
        }
        assert!(read().is_none());
        for part in &valid.signatures[..2] {
            save(&file(part), part);
        }
        assert!(read().is_none());
        let third = &valid.signatures[2];
        save(&file(third), &valid.signatures[0]);
        assert!(read().is_none());
        save(&file(third), third);
        assert_eq!(read(), Some(valid.clone()));
        assert!(
            authority
                .read_verified_head(Some((6, "current".into())))
                .is_none()
        );
        // A fourth valid witness must not make the choice depend on HashMap order.
        let alternate = sign(candidate("current"), &[1, 2, 3]);
        for part in &alternate.signatures {
            save(&file(part), part);
        }
        let head = read().unwrap();
        let mut kids: Vec<_> = authority.keys.keys().cloned().collect();
        kids.sort();
        assert_eq!(
            head.signatures
                .iter()
                .map(|s| s.issuer_kid.clone())
                .collect::<Vec<_>>(),
            kids[..3]
        );
        fs::write(file(&head.signatures[0]), vec![0; 4097]).unwrap();
        let remaining = read().unwrap();
        assert_eq!(remaining.signatures.len(), 3);
        assert!(!remaining.signatures.contains(&head.signatures[0]));
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test]
    async fn detached_feed_tracks_journal_advances_without_a_coordinator() {
        let temp = tempfile::tempdir().unwrap();
        let mut observer = router(temp.path(), 2, 2);
        let cfg = temp.path().join("config.json");
        let mut doc = config(&temp.path().join("head.json"), 2);
        doc["zones"][0].as_object_mut().unwrap().remove("head_file");
        doc["zones"][0]["attestation_dir"] = json!(temp.path());
        save(&cfg, &doc);
        observer.audit_evidence = Some(Arc::new(AuditEvidence::from_file(&cfg).unwrap()));
        let chain = InvokeAuditChain::open_with_journal(temp.path().join("journal")).unwrap();
        let publish = |part: &HeadSignature| {
            save(&temp.path().join(format!("{}.json", part.issuer_kid)), part)
        };
        for _ in 0..2 {
            let head = append(&chain, unix_now_ms() / 1000);
            assert_unavailable(&observer.audit_status(&chain, "z:work", 60).await);
            publish(&head.signatures[0]);
            assert_unavailable(&observer.audit_status(&chain, "z:work", 60).await);
            publish(&head.signatures[1]);
            let fresh = observer.audit_status(&chain, "z:work", 60).await;
            assert_eq!(fresh.last_quorum_height, Some(head.head_seq));
            assert_eq!(fresh.quorum_signers, 2);
        }
    }

    #[test]
    fn malformed_startup_authority_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("head.json");
        let cfg = temp.path().join("config.json");
        let invalid_config = |config: Value| {
            save(&cfg, &config);
            assert!(AuditEvidence::from_file(&cfg).is_err());
        };
        invalid_config(config(&path, 1));
        invalid_config(config(Path::new("relative"), 2));
        let mut feeds = config(&path, 4);
        feeds["zones"][0]["attestation_dir"] = json!(temp.path());
        invalid_config(feeds.clone());
        feeds["zones"][0]
            .as_object_mut()
            .unwrap()
            .remove("head_file");
        for count in [0, 1, 2, 5] {
            feeds["zones"][0]["signer_count"] = json!(count);
            invalid_config(feeds.clone());
        }
        for epoch in ["", "epoch/1", "bad epoch", "epoch+1", &"a".repeat(129)] {
            let mut doc = config(&path, 2);
            doc["zones"][0]["epoch_id"] = json!(epoch);
            invalid_config(doc);
        }
        assert!(valid_checkpoint_epoch("zone:work_v1.0-a"));
        assert!(valid_checkpoint_epoch(&"a".repeat(128)));
        for field in ["node_id", "public_key_hex"] {
            let mut doc = config(&path, 2);
            let signers = &mut doc["zones"][0]["signers"];
            signers[1][field] = signers[0][field].clone();
            invalid_config(doc);
        }
        let zone = config(&path, 2)["zones"][0].clone();
        invalid_config(json!({"zones":[zone, zone]}));
    }
}
