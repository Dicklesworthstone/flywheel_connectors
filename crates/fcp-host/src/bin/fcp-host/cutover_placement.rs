//! Owner-authorized placement and state measurements for the mesh cutover scorecard.

use fcp_host::ConnectorStateReplicationObservation;

use fcp_host::mesh_routing::MeshArtifactPlacement;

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
}

impl Default for PlacementQuery {
    fn default() -> Self {
        Self {
            zone: None,
            min_connectors: 3,
            replica_count: 2,
            live_replication: false,
            state_staleness_seconds: 60,
        }
    }
}

pub(super) async fn handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<PlacementQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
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

    let directory = state.mesh.as_ref().map(|router| router.directory());
    let observation = if let Some(router) = state.mesh.as_ref() {
        router
            .artifact_placement(
                lifecycle_runtime::advertised_connectors(&state.registry, &state.lifecycle),
                query.zone.as_ref(),
                query.replica_count,
            )
            .await
    } else {
        None
    };
    let catalog_count = state.registry.configured_connector_count().await;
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
        add_replication(
            &mut payload,
            &query,
            replication.as_ref().filter(|_| same_directory),
        );
    }
    if let Some(router) = state.mesh.as_ref() {
        payload["reporting_member"] = json!({
            "node_id": router.local_node().as_str(),
            "public_key_hex": hex::encode(router.local_inventory_verifying_key()),
        });
    }
    Ok(Json(payload))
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
    if status == "red" {
        payload["overall_status"] = json!("red");
    }
    // The two observed sets can overlap. Only claim the larger lower bound.
    let placement_nodes = payload["node_count"].as_u64().unwrap_or_default();
    payload["node_count"] = json!(placement_nodes.max(u64::try_from(nodes).unwrap_or_default()));
    payload["message"] = json!(format!(
        "Artifact placement is {}. Lifecycle replication is {status}. Audit quorum and policy distribution await direct evidence.",
        payload["gates"][0]["status"].as_str().unwrap_or("skip")
    ));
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
    payload["node_count"] = json!(node_count);
    payload["overall_status"] = json!(if status == "red" { "red" } else { "skip" });
    payload["message"] = json!(format!(
        "Artifact placement is {status}. Lifecycle replication, audit quorum, and policy distribution await direct evidence."
    ));
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let payload = snapshot(&query, Some(&observation), 7);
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
