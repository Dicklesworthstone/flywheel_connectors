//! Owner-authorized, zone-bound measurements for the mesh cutover scorecard.

use fcp_host::ConnectorStateReplicationObservation;

use fcp_host::mesh_routing::MeshArtifactPlacement;
use fcp_host::mesh_routing::policy_evidence::PolicyDistributionObservation;

use super::*;

pub(super) const ROUTE: &str = "/rpc/admin/mesh/cutover-gates";

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct PlacementQuery {
    zone: Option<ZoneId>,
    min_connectors: usize,
    replica_count: usize,
    live_replication: bool,
    state_staleness_seconds: u64,
    live_audit: bool,
    audit_staleness_seconds: u64,
    live_policy: bool,
    policy_peer_count: usize,
}

impl Default for PlacementQuery {
    fn default() -> Self {
        Self {
            zone: None,
            min_connectors: 3,
            replica_count: 2,
            live_replication: false,
            state_staleness_seconds: 60,
            live_audit: false,
            audit_staleness_seconds: 60,
            live_policy: false,
            policy_peer_count: 2,
        }
    }
}

pub(super) async fn handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<PlacementQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    validate_query(&query)?;
    let directory = state.mesh.as_ref().map(|router| router.directory());
    let placement = async {
        let router = state.mesh.as_ref()?;
        router
            .artifact_placement(
                lifecycle_runtime::advertised_connectors(&state.registry, &state.lifecycle),
                query.zone.as_ref(),
                query.replica_count,
            )
            .await
    };
    let policy = async {
        if !query.live_policy {
            return None;
        }
        state
            .mesh
            .as_ref()?
            .observe_policy_distribution(query.zone.as_ref()?)
            .await
    };
    let (observation, policy, catalog_count) = futures_util::join!(
        placement,
        policy,
        state.registry.configured_connector_count(),
    );
    let replication = match (
        query.live_replication,
        query.zone.as_ref(),
        state.mesh.as_ref(),
        state.connector_state_replication.as_ref(),
    ) {
        (true, Some(zone), Some(router), Some(service)) => {
            service
                .observe_replication(
                    router,
                    zone,
                    query.replica_count,
                    Duration::from_secs(query.state_staleness_seconds),
                )
                .await
        }
        _ => None,
    };
    let measured_at = std::time::Instant::now();
    // Sample the exact current journal tip after all remote reads have returned.
    let audit = match (query.live_audit, query.zone.as_ref(), state.mesh.as_ref()) {
        (true, Some(zone), Some(router)) => {
            let status = router
                .audit_status(
                    &state.invoke_audit,
                    zone.as_str(),
                    query.audit_staleness_seconds,
                )
                .await;
            status
                .quorum_freshness_secs
                .filter(|_| {
                    status.live_quorum_checkpoint_snapshot.available
                        && status.quorum_signed_checkpoints == 1
                        && status.quorum_signers >= 2
                })
                .map(|age| (status.quorum_signers, age))
        }
        _ => None,
    };
    // Do not combine samples across a membership publication or expiry.
    let same_directory = state
        .mesh
        .as_ref()
        .zip(directory.as_ref())
        .is_some_and(|(router, original)| Arc::ptr_eq(original, &router.directory()));
    let mut payload = snapshot(
        &query,
        observation.as_ref().filter(|_| same_directory),
        catalog_count,
    );
    if query.live_replication {
        let mut sample = replication.filter(|_| same_directory);
        // A slow checkpoint read can invalidate the earlier aggregate. A
        // count filtered at a different instant cannot establish a failure.
        if let Some(age) = sample.as_mut().and_then(|s| s.maximum_age_seconds.as_mut()) {
            *age = age.saturating_add(measured_at.elapsed().as_secs());
            if *age > query.state_staleness_seconds {
                sample = None;
            }
        }
        add_replication(&mut payload, &query, sample.as_ref());
    }
    if query.live_audit {
        add_audit(&mut payload, &query, audit.filter(|_| same_directory));
    }
    if query.live_policy {
        add_policy(
            &mut payload,
            &query,
            policy.as_ref().filter(|_| same_directory),
        );
    }
    finish(&mut payload);
    if let Some(router) = state.mesh.as_ref() {
        payload["reporting_member"] = json!({
            "node_id": router.local_node().as_str(),
            "public_key_hex": hex::encode(router.local_inventory_verifying_key()),
        });
    }
    Ok(Json(payload))
}

fn validate_query(query: &PlacementQuery) -> Result<(), (StatusCode, String)> {
    if query.min_connectors == 0 || query.replica_count == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "min_connectors and replica_count must be positive".to_owned(),
        ));
    }

    if query.live_replication && (query.zone.is_none() || query.state_staleness_seconds == 0) {
        return Err((
            StatusCode::BAD_REQUEST,
            "live_replication requires zone and a positive state_staleness_seconds".to_owned(),
        ));
    }

    if query.live_audit && (query.zone.is_none() || query.audit_staleness_seconds == 0) {
        return Err((
            StatusCode::BAD_REQUEST,
            "live_audit requires zone and a positive audit_staleness_seconds".to_owned(),
        ));
    }
    if query.live_policy && (query.zone.is_none() || query.policy_peer_count < 2) {
        return Err((
            StatusCode::BAD_REQUEST,
            "live_policy requires zone and policy_peer_count of at least two".to_owned(),
        ));
    }
    Ok(())
}

fn add_replication(
    payload: &mut Value,
    query: &PlacementQuery,
    sample: Option<&ConnectorStateReplicationObservation>,
) {
    let nodes = sample.map_or(0, |s| s.node_count);
    let qualifying = sample.map_or(0, |s| s.qualifying_connectors);
    let replicas = sample.map_or(0, |s| s.replica_count);
    let sequence = sample.and_then(|s| s.minimum_sequence);
    let age = sample.and_then(|s| s.maximum_age_seconds);
    let complete = sample.is_some_and(|s| s.complete);
    let advanced = sequence.is_some_and(|seq| seq > 0)
        && age.is_some_and(|secs| secs <= query.state_staleness_seconds)
        && replicas >= query.replica_count.max(2);
    let (status, reason) = if nodes >= 3 && advanced && qualifying >= query.min_connectors {
        ("green", "replica-advancement-confirmed")
    } else if complete {
        ("red", "replica-advancement-below-target")
    } else if sample.is_some() {
        ("skip", "replica-advancement-incomplete")
    } else {
        ("skip", "replica-observation-unavailable")
    };
    let gate = &mut payload["gates"][1];
    gate["predicate_text"] = json!(format!(
        "At least {} connectors have matching retained and donor roots across at least {} holders with a verified sequence advance within {}s and at least 3 observed nodes.",
        query.min_connectors,
        query.replica_count.max(2),
        query.state_staleness_seconds,
    ));
    gate["status"] = json!(status);
    gate["target"] = json!({
        "connectors_meeting_predicate": query.min_connectors,
        "replica_count": query.replica_count,
        "last_replicated_age_seconds_lte": query.state_staleness_seconds,
        "node_count_gte": 3,
    });
    gate["measured_value"] = json!({
        "telemetry_state": if status == "skip" { "unavailable" } else { "available" },
        "reason_code": reason,
        "zone": query.zone,
        "node_count": nodes,
        "connectors_meeting_predicate": qualifying,
        "replica_count": replicas,
        "last_replicated_seq": sequence,
        "last_replicated_age_seconds": age,
        "advancement_verified": advanced,
        "evidence_complete": complete,
    });
    gate["how_measured"] = json!([format!("GET {ROUTE} with live_replication=true and zone")]);
    gate["remediation"] = json!(
        "Check import and export follow grants, then repeat the observation after a synchronized state advance within the freshness window."
    );
}

fn add_audit(payload: &mut Value, query: &PlacementQuery, sample: Option<(u64, u64)>) {
    let gate = &mut payload["gates"][2];
    let verified = sample.filter(|&(signers, _)| signers >= 2);
    let signers = verified.map_or(0, |(count, _)| count);
    let age = verified.map(|(_, age)| age);
    let (status, reason) = match age {
        Some(seconds) if seconds <= query.audit_staleness_seconds => {
            ("green", "audit-quorum-fresh")
        }
        Some(_) => ("red", "audit-quorum-stale"),
        None => ("skip", "audit-quorum-unavailable"),
    };
    gate["predicate_text"] = json!(format!(
        "At least two distinct remote witnesses signed the current durable zone head within the {}s journal freshness window.",
        query.audit_staleness_seconds,
    ));
    gate["status"] = json!(status);
    gate["target"] = json!({
        "quorum_signed_checkpoints": 1,
        "quorum_signers": 2,
        "checkpoint_age_seconds_lte": query.audit_staleness_seconds,
        "node_count_gte": 3,
    });
    gate["measured_value"] = json!({
        "zone": query.zone,
        "telemetry_state": if verified.is_some() { "available" } else { "unavailable" },
        "reason_code": reason,
        "node_count": signers.saturating_add(1),
        "quorum_signed_checkpoints": u64::from(verified.is_some()),
        "quorum_signers": signers,
        "checkpoint_age_seconds": age,
        "checkpoint_verified": verified.is_some(),
    });
    gate["how_measured"] = json!([format!("GET {ROUTE} with live_audit=true and zone")]);
    gate["remediation"] = json!(
        "Publish a fresh quorum checkpoint matching the exact durable journal tip and the configured witness committee."
    );
}

fn add_policy(
    payload: &mut Value,
    query: &PlacementQuery,
    sample: Option<&PolicyDistributionObservation>,
) {
    let gate = &mut payload["gates"][3];
    let nodes = sample.map_or(0, |s| s.node_count);
    let peers = sample.map_or(0, |s| s.matching_peers);
    let complete = sample.is_some_and(|s| s.complete);
    let (status, reason) = if nodes >= 3 && peers >= query.policy_peer_count.max(2) && peers < nodes
    {
        ("green", "policy-bundle-matched")
    } else if complete {
        ("red", "policy-bundle-below-target")
    } else {
        ("skip", "policy-bundle-incomplete")
    };
    gate["predicate_text"] = json!(format!(
        "At least {} other mesh members independently verify and retain the same owner-signed bundle for this zone.",
        query.policy_peer_count,
    ));
    gate["status"] = json!(status);
    gate["target"] = json!({
        "peer_count": query.policy_peer_count,
        "verified_owner_signatures": true,
        "node_count_gte": 3,
    });
    gate["measured_value"] = json!({
        "zone": query.zone,
        "telemetry_state": if status == "skip" { "unavailable" } else { "available" },
        "reason_code": reason,
        "node_count": nodes,
        "peer_count": peers,
        "verified_owner_signatures": peers > 0,
        "owner_signature_age_seconds": sample.and_then(|s| s.owner_signature_age_seconds),
        "evidence_complete": complete,
    });
    gate["how_measured"] = json!([format!("GET {ROUTE} with live_policy=true and zone")]);
    gate["remediation"] = json!(
        "Check zone peer grants, pinned owner keys and the currently applied signed bundle on every member."
    );
}

fn finish(payload: &mut Value) {
    let gates = &payload["gates"];
    let statuses = [0, 1, 2, 3].map(|i: usize| gates[i]["status"].as_str().unwrap_or("skip"));
    let overall = if statuses.contains(&"red") {
        "red"
    } else if statuses == ["green"; 4] {
        "green"
    } else {
        "skip"
    };
    // Each gate has its own node floor. The observed sets can overlap.
    let nodes = (0_usize..4)
        .filter_map(|i| gates[i]["measured_value"]["node_count"].as_u64())
        .max()
        .unwrap_or_default();
    payload["message"] = json!(format!(
        "Artifact placement is {}. Lifecycle replication is {}. Audit quorum is {}. Policy distribution is {}.",
        statuses[0], statuses[1], statuses[2], statuses[3],
    ));
    payload["overall_status"] = json!(overall);
    payload["node_count"] = json!(nodes);
}

fn snapshot(
    query: &PlacementQuery,
    observation: Option<&MeshArtifactPlacement>,
    catalog_count: usize,
) -> Value {
    let node_count = observation.map_or(0, |sample| sample.node_count);
    let replicas = observation.map_or(0, |sample| sample.max_replicas);
    let qualifying = observation.map_or(0, |sample| sample.qualifying_connectors);
    let complete = observation.is_some_and(|sample| sample.complete);
    let satisfied = node_count >= 3
        && qualifying >= query.min_connectors
        && replicas >= query.replica_count.max(2);
    let (status, reason, remediation) = if satisfied {
        (
            "green",
            "retained-artifact-placement-confirmed",
            "Maintain the observed replicas across eligible mesh members.",
        )
    } else if complete {
        (
            "red",
            "retained-artifact-placement-below-target",
            "Admit identical connector images on enough eligible nodes in the same zone to meet the requested targets.",
        )
    } else if observation.is_none() {
        (
            "skip",
            "mesh-placement-observation-unavailable",
            "Configure a current mesh membership and collect retained-image evidence from its members.",
        )
    } else {
        (
            "skip",
            "retained-artifact-placement-incomplete",
            "Restore current mesh membership and signed peer evidence for retained images, then repeat the measurement.",
        )
    };

    let mut payload = host_mesh_cutover_gates_payload(catalog_count);
    let placement = &mut payload["gates"][0];
    placement["predicate_text"] = json!(format!(
        "At least {} connectors have a retained image shared by at least {} nodes in a common zone, with at least 3 observed nodes.",
        query.min_connectors,
        query.replica_count.max(2),
    ));
    placement["status"] = json!(status);
    placement["target"]["connectors_meeting_predicate"] = json!(query.min_connectors);
    placement["target"]["placement.replica_count"] = json!(query.replica_count);
    placement["measured_value"] = json!({
        "telemetry_state": if status == "skip" { "unavailable" } else { "available" },
        "reason_code": reason,
        "zone": query.zone,
        "node_count": node_count,
        "catalog_connector_count": catalog_count,
        "connectors_meeting_predicate": qualifying,
        "placement.replica_count": replicas,
        "placement.has_mesh_replica": replicas >= 2,
        "evidence_complete": complete,
    });
    placement["how_measured"] = json!([format!("GET {ROUTE}")]);
    placement["remediation"] = json!(remediation);
    payload["source"] = json!("fcp-host-mesh-placement");
    payload["zone"] = json!(query.zone);
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additional_measurements_require_positive_zone_bound_targets() {
        for value in [
            json!({"live_policy": true}),
            json!({"live_audit": true}),
            json!({"zone": "z:work", "live_audit": true, "audit_staleness_seconds": 0}),
            json!({"zone": "z:work", "live_policy": true, "policy_peer_count": 1}),
        ] {
            let query = serde_json::from_value(value).unwrap();
            assert_eq!(
                validate_query(&query).unwrap_err().0,
                StatusCode::BAD_REQUEST
            );
        }
        let query: PlacementQuery = serde_json::from_value(json!({
            "zone": "z:work", "live_replication": true, "live_audit": true, "live_policy": true
        }))
        .unwrap();
        assert!(validate_query(&query).is_ok());
        assert_eq!(query.audit_staleness_seconds, 60);
        assert_eq!(query.policy_peer_count, 2);
    }

    #[test]
    fn green_requires_four_independent_measurements_and_any_failure_wins() {
        let query = PlacementQuery {
            zone: Some(ZoneId::work()),
            live_replication: true,
            live_audit: true,
            live_policy: true,
            audit_staleness_seconds: 15,
            ..Default::default()
        };
        let placement = MeshArtifactPlacement {
            node_count: 3,
            qualifying_connectors: 3,
            max_replicas: 2,
            complete: true,
        };
        let replication = ConnectorStateReplicationObservation {
            node_count: 3,
            qualifying_connectors: 3,
            replica_count: 2,
            minimum_sequence: Some(9),
            maximum_age_seconds: Some(30),
            complete: true,
        };
        let mut policy = PolicyDistributionObservation {
            node_count: 3,
            matching_peers: 2,
            complete: false,
            owner_signature_age_seconds: None,
        };
        let mut payload = snapshot(&query, Some(&placement), 5);
        add_replication(&mut payload, &query, Some(&replication));
        add_policy(&mut payload, &query, Some(&policy));
        for (sample, expected) in [
            (None, "skip"),
            (Some((1, 5)), "skip"),
            (Some((2, 15)), "green"),
            (Some((2, 16)), "red"),
        ] {
            add_audit(&mut payload, &query, sample);
            finish(&mut payload);
            assert_eq!(payload["gates"][2]["status"], expected);
            assert_eq!(
                payload["gates"][2]["target"]["checkpoint_age_seconds_lte"],
                15
            );
            assert_eq!(payload["gates"][3]["status"], "green");
            assert_eq!(payload["overall_status"], expected);
            assert_eq!(payload["node_count"], 3);
        }
        policy.matching_peers = 1;
        add_policy(&mut payload, &query, Some(&policy));
        finish(&mut payload);
        assert_eq!(payload["gates"][3]["status"], "skip");
        assert_eq!(payload["overall_status"], "red");
        add_audit(&mut payload, &query, Some((3, 1)));
        for (nodes, complete, expected) in [(3, false, "skip"), (3, true, "red"), (2, true, "red")]
        {
            policy.node_count = nodes;
            policy.complete = complete;
            add_policy(&mut payload, &query, Some(&policy));
            finish(&mut payload);
            assert_eq!(payload["gates"][3]["status"], expected);
            assert_eq!(payload["overall_status"], expected);
            assert_eq!(payload["node_count"], 4);
        }
    }

    #[test]
    fn lifecycle_evidence_never_overrides_other_gates_or_relaxes_the_node_floor() {
        let query = PlacementQuery {
            zone: Some(ZoneId::work()),
            live_replication: true,
            min_connectors: 1,
            state_staleness_seconds: 20,
            ..Default::default()
        };
        for (nodes, count, complete, expected) in [
            (3, 1, false, "green"),
            (3, 1, true, "green"),
            (2, 1, true, "red"),
            (2, 1, false, "skip"),
            (3, 0, false, "skip"),
            (3, 0, true, "red"),
        ] {
            let sample = ConnectorStateReplicationObservation {
                node_count: nodes,
                qualifying_connectors: count,
                replica_count: 2,
                minimum_sequence: (count > 0).then_some(12),
                maximum_age_seconds: (count > 0).then_some(20),
                complete,
            };
            let mut payload = snapshot(&query, None, 0);
            add_replication(&mut payload, &query, Some(&sample));
            finish(&mut payload);
            let gate = &payload["gates"][1];
            assert_eq!(gate["status"], expected);
            assert_eq!(gate["target"]["node_count_gte"], 3);
            assert_eq!(gate["target"]["last_replicated_age_seconds_lte"], 20);
            assert_eq!(gate["measured_value"]["zone"], "z:work");
            assert_eq!(gate["measured_value"]["advancement_verified"], count > 0);
            assert_eq!(payload["gates"][0]["status"], "skip");
            assert_eq!(
                payload["overall_status"],
                if expected == "red" { "red" } else { "skip" }
            );
        }
    }

    #[test]
    fn partial_evidence_can_prove_placement_and_only_complete_evidence_disproves_it() {
        let query = PlacementQuery {
            zone: Some(ZoneId::work()),
            min_connectors: 2,
            replica_count: 3,
            ..Default::default()
        };
        for (nodes, qualifying, replicas, complete, expected) in [
            (3, 2, 3, false, "green"),
            (3, 2, 3, true, "green"),
            (3, 1, 3, false, "skip"),
            (2, 0, 2, false, "skip"),
            (3, 1, 2, true, "red"),
            (2, 0, 2, true, "red"),
        ] {
            let observation = MeshArtifactPlacement {
                node_count: nodes,
                qualifying_connectors: qualifying,
                max_replicas: replicas,
                complete,
            };
            let mut payload = snapshot(&query, Some(&observation), 7);
            finish(&mut payload);
            let gate = &payload["gates"][0];
            assert_eq!(gate["gate_id"], "mesh-inventory-placement");
            assert_eq!(gate["status"], expected);
            assert_eq!(
                payload["overall_status"],
                if expected == "red" { "red" } else { "skip" }
            );
            assert_eq!(gate["target"]["connectors_meeting_predicate"], 2);
            assert_eq!(gate["target"]["placement.replica_count"], 3);
            assert_eq!(gate["measured_value"]["zone"], "z:work");
            assert_eq!(payload["zone"], "z:work");
            assert_eq!(gate["measured_value"]["placement.replica_count"], replicas);
            assert_eq!(
                gate["measured_value"]["connectors_meeting_predicate"],
                qualifying
            );
            assert_eq!(
                gate["measured_value"]["telemetry_state"],
                if expected == "skip" {
                    "unavailable"
                } else {
                    "available"
                }
            );
            assert!(
                payload["gates"].as_array().unwrap()[1..]
                    .iter()
                    .all(|row| row["status"] == "skip")
            );
        }
    }
}
