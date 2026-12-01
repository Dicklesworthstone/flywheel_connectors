//! Direct placement evidence from retained execution images. Only the protected
//! cutover read uses this aggregation. It measures admission-time image hashes
//! attested by current members, independently of durable object replication.

use std::collections::{HashMap, HashSet};
use std::future::Future;

use fcp_core::{ConnectorId, ZoneId};
use fcp_mesh::invoke_route::MAX_ADVERTISED_CONNECTORS;
use serde::Deserialize;

use super::{
    AdvertisedConnector, MeshPeerAdvertisement, MeshPeerDirectory, MeshRouter, unix_now_ms,
};

const MAX_OBSERVATION_AGE_MS: u64 = 60_000;
const MAX_PLACEMENT_ROWS: usize = 65_536;

/// Lower bounds observed across distinct authorized signing identities.
#[derive(Debug, PartialEq, Eq)]
pub struct MeshArtifactPlacement {
    /// Local node plus peers with fresh authenticated inventory.
    pub node_count: usize,
    /// Distinct connector IDs with enough matching images in a common zone.
    pub qualifying_connectors: usize,
    /// Largest matching holder count for any single connector, zone and image.
    pub max_replicas: usize,
    /// Every configured peer and relevant advertisement furnished usable evidence.
    pub complete: bool,
}

#[derive(Deserialize)]
struct RetainedSummary {
    id: String,
    mesh_retained_artifact_v1: String,
}

fn image_digest(row: &AdvertisedConnector) -> Option<[u8; 32]> {
    let summary: RetainedSummary = serde_json::from_str(row.summary_json.as_deref()?).ok()?;
    let digest = summary.mesh_retained_artifact_v1;
    if summary.id != row.connector_id
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = [0; 32];
    hex::decode_to_slice(digest, &mut bytes).ok()?;
    Some(bytes)
}

#[derive(Default)]
struct ObservedImages {
    holders: HashMap<(String, String, [u8; 32]), usize>,
    examined: usize,
    incomplete: bool,
}

impl ObservedImages {
    // Called once per independent identity. Duplicate connector declarations
    // make an inventory ambiguous. Repeated zones on a row count only once.
    fn add_node(&mut self, rows: &[AdvertisedConnector], zone: Option<&ZoneId>) -> Option<()> {
        self.incomplete |= rows.is_empty() || rows.len() >= MAX_ADVERTISED_CONNECTORS;
        let mut connectors = HashSet::new();
        for row in rows {
            self.examined = self.examined.checked_add(1 + row.zones.len())?;
            if self.examined > MAX_PLACEMENT_ROWS || !connectors.insert(&row.connector_id) {
                return None;
            }
            let mut zones = HashSet::new();
            for name in &row.zones {
                if zone.is_none_or(|selected| selected.as_str() == name) {
                    zones.insert(name);
                }
            }
            if zones.is_empty() {
                continue;
            }
            let Some(digest) = image_digest(row) else {
                self.incomplete = true;
                continue;
            };
            if row.connector_id.parse::<ConnectorId>().is_err() {
                return None;
            }
            for name in zones {
                if name.parse::<ZoneId>().is_err() {
                    return None;
                }
                let key = (row.connector_id.clone(), name.clone(), digest);
                *self.holders.entry(key).or_default() += 1;
            }
        }
        Some(())
    }

    fn finish(&self, node_count: usize, replica_count: usize) -> MeshArtifactPlacement {
        // A single local installation cannot establish a mesh replica.
        let minimum = replica_count.max(2);
        let qualifying: HashSet<_> = self
            .holders
            .iter()
            .filter(|(_, count)| **count >= minimum)
            .map(|((id, _, _), _)| id)
            .collect();
        MeshArtifactPlacement {
            node_count,
            qualifying_connectors: qualifying.len(),
            max_replicas: self.holders.values().copied().max().unwrap_or(0),
            complete: !self.incomplete,
        }
    }
}

fn measure(
    directory: &MeshPeerDirectory,
    local_key: [u8; 32],
    local: &[AdvertisedConnector],
    advertisements: &[MeshPeerAdvertisement],
    zone: Option<&ZoneId>,
    replica_count: usize,
    clock: impl Fn() -> u64,
) -> Option<MeshArtifactPlacement> {
    let now = clock();
    let mut oldest = now;
    let mut observed = ObservedImages::default();
    observed.add_node(local, zone)?;
    let mut keys = HashSet::from([local_key]);
    let mut endpoints = HashSet::new();
    // Aliases for a signing identity or endpoint are not independent replicas.
    for peer in directory.peers() {
        if !keys.insert(peer.verifying_key.to_bytes()) || !endpoints.insert(&peer.endpoint) {
            return None;
        }
    }
    let mut verified = HashSet::new();
    for ad in advertisements {
        if ad.issued_at_ms > now
            || now - ad.issued_at_ms > MAX_OBSERVATION_AGE_MS
            || ad
                .verify(&ad.node_id, directory, now, MAX_OBSERVATION_AGE_MS)
                .is_err()
        {
            continue;
        }
        if !verified.insert(&ad.node_id) {
            return None;
        }
        oldest = oldest.min(ad.issued_at_ms);
        observed.add_node(&ad.connectors, zone)?;
    }
    if verified.is_empty() {
        return None;
    }
    observed.incomplete |= verified.len() != directory.peers().count();
    let result = observed.finish(1 + verified.len(), replica_count);
    (clock().saturating_sub(oldest) <= MAX_OBSERVATION_AGE_MS).then_some(result)
}

impl MeshRouter {
    /// Measure matching retained artifacts from recently signed member inventories.
    /// Missing reports can only lower the proven count. Expired or changed
    /// membership invalidates the collection, including a concurrent key rotation.
    pub async fn artifact_placement(
        &self,
        local: impl Future<Output = Vec<AdvertisedConnector>> + Send,
        zone: Option<&ZoneId>,
        replica_count: usize,
    ) -> Option<MeshArtifactPlacement> {
        let started = std::time::Instant::now();
        let wall_start = unix_now_ms();
        let clock =
            || {
                unix_now_ms().max(wall_start.saturating_add(
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                ))
            };
        let snapshot = self.trusted_directory().ok()?;
        let advertisements = self
            .advertisements
            .collect(&snapshot, |peer| async move {
                self.fetch_advertisement(&peer.endpoint).await
            })
            .await;
        self.ensure_current_directory(&snapshot).ok()?;
        let local = local.await;
        let observed = measure(
            &snapshot,
            self.signing_key.verifying_key().to_bytes(),
            &local,
            &advertisements,
            zone,
            replica_count,
            clock,
        )?;
        self.ensure_current_directory(&snapshot).ok()?;
        Some(observed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fcp_core::TailscaleNodeId;
    use fcp_crypto::ed25519::Ed25519SigningKey;
    use fcp_mesh::invoke_route::MeshPeerConfig;

    const NOW: u64 = 1_000_000;
    const ID: &str = "fcp.github:enterprise:v1";

    fn row(id: &str, zones: &[&str], byte: u8) -> AdvertisedConnector {
        AdvertisedConnector {
            connector_id: id.to_owned(),
            zones: zones.iter().map(|s| (*s).to_owned()).collect(),
            singleton_writer: false,
            summary_json: Some(
                serde_json::json!({
                    "id": id,
                    "mesh_retained_artifact_v1": hex::encode([byte; 32]),
                })
                .to_string(),
            ),
        }
    }

    #[test]
    fn groups_exact_images_by_connector_and_zone_once_per_node() {
        let mut images = ObservedImages::default();
        let local = row(ID, &["z:work", "z:private", "z:work"], 1);
        images.add_node(std::slice::from_ref(&local), None).unwrap();
        assert_eq!(images.finish(1, 1).qualifying_connectors, 0);
        images.add_node(&[row(ID, &["z:work"], 2)], None).unwrap();
        images.add_node(&[row(ID, &["z:owner"], 1)], None).unwrap();
        assert_eq!(images.finish(3, 2).max_replicas, 1);
        images.add_node(std::slice::from_ref(&local), None).unwrap();
        let measured = images.finish(4, 2);
        assert_eq!(measured.max_replicas, 2);
        assert_eq!(measured.qualifying_connectors, 1);
        assert!(measured.complete);
        assert_eq!(images.finish(4, 3).qualifying_connectors, 0);
        let mut restricted = ObservedImages::default();
        restricted
            .add_node(&[local], Some(&ZoneId::owner()))
            .unwrap();
        assert_eq!(restricted.finish(1, 1).max_replicas, 0);
    }

    #[test]
    fn legacy_claims_and_mismatched_inner_id_do_not_attest_replicas() {
        let mut images = ObservedImages::default();
        let mut unknown = row(ID, &["z:work"], 3);
        unknown.summary_json = None;
        images.add_node(&[unknown.clone()], None).unwrap();
        unknown.connector_id = "fcp.slack:enterprise:v1".into();
        unknown.summary_json = row(ID, &["z:work"], 3).summary_json;
        images.add_node(&[unknown.clone()], None).unwrap();
        assert_eq!(images.finish(2, 2).max_replicas, 0);
        assert!(!images.finish(2, 2).complete);
        assert!(images.add_node(&[unknown.clone(), unknown], None).is_none());
    }

    #[test]
    fn only_distinct_current_signers_supply_peer_evidence() {
        let local = Ed25519SigningKey::generate();
        let first = Ed25519SigningKey::generate();
        let second = Ed25519SigningKey::generate();
        let peer = |id: &str, port: u16, key: &Ed25519SigningKey| MeshPeerConfig {
            node_id: id.to_owned(),
            endpoint: format!("http://127.0.0.1:{port}"),
            public_key_hex: hex::encode(key.verifying_key().to_bytes()),
        };
        let configs = [peer("a", 9081, &first), peer("b", 9082, &second)];
        let directory =
            MeshPeerDirectory::from_configs(TailscaleNodeId::new("local"), &configs).unwrap();
        let rows = vec![row(ID, &["z:work"], 4)];
        let ad = |key: &Ed25519SigningKey, id: &str, when| {
            MeshPeerAdvertisement::sign(key, TailscaleNodeId::new(id), when, rows.clone())
        };
        let check = |directory: &MeshPeerDirectory, ads: &[MeshPeerAdvertisement]| {
            measure(
                directory,
                local.verifying_key().to_bytes(),
                &rows,
                ads,
                None,
                2,
                || NOW,
            )
        };
        let a = ad(&first, "a", NOW);
        let b = ad(&second, "b", NOW);
        let full = check(&directory, &[a.clone(), b.clone()]).unwrap();
        assert_eq!(
            full,
            MeshArtifactPlacement {
                node_count: 3,
                qualifying_connectors: 1,
                max_replicas: 3,
                complete: true,
            }
        );
        for bad in [
            ad(&second, "b", NOW - MAX_OBSERVATION_AGE_MS - 1),
            ad(&second, "b", NOW + 1),
            ad(&first, "b", NOW),
        ] {
            let partial = check(&directory, &[a.clone(), bad]).unwrap();
            assert_eq!(partial.node_count, 2);
            assert_eq!(partial.max_replicas, 2);
            assert!(!partial.complete);
        }
        let sampled = std::cell::Cell::new(false);
        let tick = || if sampled.replace(true) { NOW + 1 } else { NOW };
        let boundary = ad(&first, "a", NOW - MAX_OBSERVATION_AGE_MS);
        assert!(
            measure(
                &directory,
                local.verifying_key().to_bytes(),
                &rows,
                &[boundary],
                None,
                2,
                tick
            )
            .is_none()
        );
        let aliased = MeshPeerDirectory::from_configs(
            TailscaleNodeId::new("local"),
            &[peer("a", 9081, &first), peer("b", 9082, &first)],
        )
        .unwrap();
        assert!(check(&aliased, &[a, b]).is_none());
    }
}
