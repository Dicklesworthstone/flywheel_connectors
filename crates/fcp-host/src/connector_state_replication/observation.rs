//! Read-only comparison of retained singleton histories with independently
//! authorized donor discoveries. No state import, lease or activation.

use std::collections::HashSet;
use std::sync::Weak;

use fcp_core::TailscaleNodeId;
use fcp_mesh::invoke_route::MeshPeerDirectory;
use futures_util::lock::Mutex;

use super::*;
use crate::connector_state_recovery::{read_while_authorized, within_recovery_budget};
use crate::mesh_routing::MeshRouter;

const TOTAL_BUDGET: Duration = Duration::from_secs(12);
const DONOR_BUDGET: Duration = Duration::from_secs(3);
const MAX_COMPARISONS: usize = 32;

/// Lower bounds for one zone, without disclosing donor or state IDs.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ConnectorStateReplicationObservation {
    /// Recipient plus distinct authenticated donors matching retained roots.
    pub node_count: usize,
    /// Distinct connectors with enough advancing holders of one exact root.
    pub qualifying_connectors: usize,
    /// Largest advancing group including this recipient.
    pub replica_count: usize,
    /// Lowest advancing sequence across qualifying groups.
    pub minimum_sequence: Option<u64>,
    /// Conservative upper bound on time since advancement across those groups.
    pub maximum_age_seconds: Option<u64>,
    /// Every selected grant yielded conclusive evidence, including negatives.
    pub complete: bool,
}

// One slot per immutable startup grant. Weak references prevent old directory
// generations from being retained. Publication resets the affected baselines.
#[derive(Default)]
pub(super) struct ObservationHistory {
    samples: Mutex<HashMap<String, (Weak<MeshPeerDirectory>, Progress)>>,
}

#[derive(Clone, Copy)]
struct Progress {
    tip: ObjectId,
    sequence: u64,
    last_read_started: Instant,
    unchanged_since: Instant,
    advanced_after: Option<Instant>,
}

impl Progress {
    fn observe(
        previous: Option<Self>,
        tip: ObjectId,
        sequence: u64,
        started: Instant,
        finished: Instant,
    ) -> Self {
        // The actual advance happened somewhere between observations. Its
        // age can be as great as the time since the *previous* read began.
        // Re-reading a tip cannot move that bound forward.
        if let Some(old) = previous
            && old.tip == tip
        {
            return Self {
                last_read_started: started,
                ..old
            };
        }
        Self {
            tip,
            sequence,
            last_read_started: started,
            unchanged_since: finished,
            advanced_after: previous
                .filter(|old| sequence > old.sequence)
                .map(|old| old.last_read_started),
        }
    }
}

#[derive(Default)]
struct Holders<'a> {
    donors: HashSet<&'a str>,
    oldest_age: Duration,
}

fn summarize<'a>(
    matches: impl IntoIterator<Item = (&'a ConnectorStateFollowGrant, ObjectId, Progress)>,
    replica_count: usize,
    staleness: Duration,
    now: Instant,
    complete: bool,
) -> ConnectorStateReplicationObservation {
    let mut result = ConnectorStateReplicationObservation {
        complete,
        ..Default::default()
    };
    let mut groups = HashMap::new();
    let mut donors = HashSet::new();
    for (grant, root, progress) in matches {
        donors.insert(grant.peer_node.as_str());
        let advance = progress.advanced_after.map(|time| now.duration_since(time));
        let Some(age) = advance.filter(|age| *age <= staleness) else {
            // A baseline or a long gap cannot establish a negative until
            // this same tip has been seen throughout the requested window.
            result.complete &= now.duration_since(progress.unchanged_since) > staleness;
            continue;
        };
        let group = groups
            .entry((&grant.scope, root, progress.sequence))
            .or_insert_with(Holders::default);
        group.donors.insert(grant.peer_node.as_str());
        group.oldest_age = group.oldest_age.max(age);
    }
    let mut connectors = HashSet::new();
    for ((scope, _, seq), group) in groups {
        let holders = group.donors.len() + 1;
        result.replica_count = result.replica_count.max(holders);
        if holders < replica_count.max(2) {
            continue;
        }
        connectors.insert(&scope.connector_id);
        let age = group.oldest_age;
        let seconds = age
            .as_secs()
            .saturating_add(u64::from(age.subsec_nanos() > 0));
        result.minimum_sequence = Some(result.minimum_sequence.map_or(seq, |n| n.min(seq)));
        result.maximum_age_seconds = Some(
            result
                .maximum_age_seconds
                .map_or(seconds, |n| n.max(seconds)),
        );
    }
    result.node_count = donors.len() + 1;
    result.qualifying_connectors = connectors.len();
    result
}

impl ConnectorStateReplicationService {
    /// Measure only import-follow grants in one explicitly selected zone.
    ///
    /// Each match requires a fresh nonce-bound signed discovery from the
    /// donor and a bounded, uncached, fully authenticated recipient walk.
    /// First observations establish baselines. A strictly higher signed tip
    /// must contain the baseline in its ancestry. Host restarts and directory
    /// publications reset this process-local evidence.
    ///
    /// Returns no evidence when disabled, busy, over budget, or when the
    /// membership snapshot cannot identify independent holders.
    pub async fn observe_replication(
        &self,
        router: &MeshRouter,
        zone: &ZoneId,
        replica_count: usize,
        staleness: Duration,
    ) -> Option<ConnectorStateReplicationObservation> {
        let started = Instant::now();
        let mut history = self.observations.samples.try_lock()?;
        let directory = router.directory();
        let mut keys = HashSet::from([router.local_inventory_verifying_key()]);
        let mut endpoints = HashSet::new();
        for peer in directory.peers() {
            if !keys.insert(peer.verifying_key.to_bytes()) || !endpoints.insert(&peer.endpoint) {
                return None;
            }
        }
        let mut grants: Vec<_> = self
            .follow_grants
            .values()
            .filter(|registered| {
                registered.grant.direction == ConnectorStateTransferDirection::Import
                    && &registered.grant.scope.zone_id == zone
                    && registered.check_at(Utc::now(), Instant::now()).is_ok()
            })
            .collect();
        if grants.is_empty() || grants.len() > MAX_COMPARISONS || staleness.is_zero() {
            return None;
        }
        grants.sort_unstable_by(|a, b| a.grant.grant_id.cmp(&b.grant.grant_id));
        let collect = async {
            let mut matches = Vec::new();
            let mut complete = true;
            for registered in &grants {
                let grant = &registered.grant;
                let prior = history
                    .get(&grant.grant_id)
                    .and_then(|(authority, sample)| {
                        Arc::ptr_eq(&authority.upgrade()?, &directory).then_some(*sample)
                    });
                let began = Instant::now();
                let read = self.compare_head(router, grant, prior.map(|old| old.tip), began);
                match within_recovery_budget(began, DONOR_BUDGET, read).await {
                    Ok(Ok(Some((root, tip, seq)))) => {
                        let progress = Progress::observe(prior, tip, seq, began, Instant::now());
                        matches.push((grant, root, progress));
                    }
                    Ok(Ok(None)) => {}
                    _ => complete = false,
                }
            }
            if !Arc::ptr_eq(&directory, &router.directory())
                || grants
                    .iter()
                    .any(|entry| entry.check_at(Utc::now(), Instant::now()).is_err())
            {
                return None;
            }
            for (grant, _, progress) in &matches {
                history.insert(
                    grant.grant_id.clone(),
                    (Arc::downgrade(&directory), *progress),
                );
            }
            Some(summarize(
                matches,
                replica_count,
                staleness,
                Instant::now(),
                complete,
            ))
        };
        within_recovery_budget(started, TOTAL_BUDGET, collect)
            .await
            .ok()?
    }

    async fn compare_head(
        &self,
        router: &MeshRouter,
        grant: &ConnectorStateFollowGrant,
        previous_tip: Option<ObjectId>,
        started: Instant,
    ) -> HostResult<Option<(ObjectId, ObjectId, u64)>> {
        let request = ConnectorStateDiscoveryRequest {
            grant_id: grant.grant_id.clone(),
            scope: grant.scope.clone(),
            limits: grant.limits,
        };
        let (authority, store) = self.authorize_follow(
            ConnectorStateTransferDirection::Import,
            &grant.peer_node,
            &request,
        )?;
        let store = store.shared()?;
        let unavailable = || HostError::Unavailable("state comparison unavailable".to_owned());
        let node = TailscaleNodeId::try_new(&grant.peer_node).map_err(|_| unavailable())?;
        let peer = router
            .state_transfer_peer(&node)
            .map_err(|_| unavailable())?;
        let check = || {
            if started.elapsed() >= DONOR_BUDGET {
                return Err(unavailable());
            }
            check_grant_expiry(authority)?;
            router
                .check_state_transfer_peer(&peer)
                .map_err(|_| unavailable())
        };
        check()?;
        let permit = self.runtime.admit(&grant.peer_node, request.limits)?;
        let compare = async {
            let local = store
                .read_current_head_checked(request.limits.store_limits(), previous_tip, || {
                    check().map_err(|_| ConnectorStateStoreError::InvalidReplica {
                        reason: "state comparison authority lost".to_owned(),
                    })
                })
                .await
                .map_err(state_transfer_error)?;
            let Some(local) = local else { return Ok(None) };
            let Some((tip, seq)) = local.tip else {
                return Ok(None);
            };
            check()?;
            let reply = router
                .forward_connector_state_discover(&peer, request.to_json()?)
                .await
                .map_err(|_| unavailable())?;
            if reply.status != 200 {
                return Err(unavailable());
            }
            let root = ConnectorStateDiscoveryResponse::verified_root(&reply.body_json, &request)?;
            Ok((local.root_object_id == root).then_some((root, tip, seq)))
        };
        let matched = read_while_authorized(compare, check).await?;
        permit.check(&self.runtime, &grant.peer_node, request.limits)?;
        Ok(matched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(peer: &str) -> ConnectorStateFollowGrant {
        ConnectorStateFollowGrant {
            grant_id: format!("grant-{peer}"),
            direction: ConnectorStateTransferDirection::Import,
            peer_node: peer.to_owned(),
            scope: ConnectorStateTransferScope {
                connector_id: ConnectorId::from_static("fcp.test.state:utility:1.0.0"),
                zone_id: ZoneId::work(),
                instance_id: None,
            },
            expires_at: Utc::now() + chrono::Duration::hours(1),
            limits: ConnectorStateTransferLimits {
                max_objects: 16,
                max_canonical_bytes: 65_536,
                max_wire_bytes: 131_072,
            },
        }
    }

    #[test]
    fn only_new_signed_tips_refresh_progress_and_the_old_read_bounds_age() {
        let donor = grant("one");
        let root = ObjectId::from_bytes([1; 32]);
        let tip = ObjectId::from_bytes([2; 32]);
        let next = ObjectId::from_bytes([3; 32]);
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let evaluate = |sample, now| {
            summarize(
                [(&donor, root, sample)],
                1,
                Duration::from_secs(10),
                now,
                true,
            )
        };
        let baseline = Progress::observe(None, tip, 7, start, at(1));
        assert!(!evaluate(baseline, at(2)).complete);
        assert_eq!(evaluate(baseline, at(2)).qualifying_connectors, 0);
        let advanced = Progress::observe(Some(baseline), next, 8, at(3), at(4));
        let repeat = Progress::observe(Some(advanced), next, 8, at(8), at(9));
        let current = evaluate(repeat, at(10));
        assert_eq!(current.maximum_age_seconds, Some(10));
        assert_eq!(current.minimum_sequence, Some(8));
        assert_eq!(current.qualifying_connectors, 1);
        assert_eq!(current.replica_count, 2);
        assert_eq!(evaluate(repeat, at(11)).qualifying_connectors, 0);
        assert!(evaluate(repeat, at(15)).complete);
        let late = Progress::observe(Some(baseline), next, 8, at(20), at(21));
        assert_eq!(evaluate(late, at(21)).qualifying_connectors, 0);
        assert!(!evaluate(late, at(21)).complete);
    }

    #[test]
    fn replication_never_adds_alias_grants_different_instances_or_unmatched_roots() {
        let one = grant("one");
        let two = grant("two");
        let mut alias = one.clone();
        alias.grant_id = "second-grant".to_owned();
        let mut other = two.clone();
        other.scope.instance_id = Some(InstanceId::new());
        let root = ObjectId::from_bytes([1; 32]);
        let other_root = ObjectId::from_bytes([2; 32]);
        let now = Instant::now();
        let sample = Progress {
            tip: ObjectId::from_bytes([3; 32]),
            sequence: 1,
            last_read_started: now,
            unchanged_since: now,
            advanced_after: Some(now),
        };
        let measure = |rows| summarize(rows, 3, Duration::from_secs(10), now, true);
        let rows = [
            (&one, root, sample),
            (&alias, root, sample),
            (&other, root, sample),
            (&two, other_root, sample),
        ];
        let split = measure(rows);
        assert_eq!(split.qualifying_connectors, 0);
        assert_eq!(split.replica_count, 2);
        let joined = measure([rows[0], rows[1], rows[2], (&two, root, sample)]);
        assert_eq!(joined.node_count, 3);
        assert_eq!(joined.replica_count, 3);
        assert_eq!(joined.qualifying_connectors, 1);
        assert_eq!(
            summarize(rows, 2, Duration::from_secs(10), now, true).qualifying_connectors,
            1
        );
    }
}
