//! Owner-protected measurements for the mesh cutover evaluator.

use anyhow::Result;
use serde_json::{Value, json};

use super::mesh_cmd::{CutoverGateStatus, MeshCutoverGate, MeshCutoverGateArgs};
use super::{
    CliExitCode, DispatchOutcome, HostAdminClient, MeshCutoverGatesArgs, ZoneId,
    mesh_inventory_credential, resolve_host_config,
};

const ROUTE: &str = "/rpc/admin/mesh/cutover-gates";

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct LiveChecks {
    replication: bool,
    audit: bool,
    policy: bool,
}

impl From<&MeshCutoverGatesArgs> for LiveChecks {
    fn from(args: &MeshCutoverGatesArgs) -> Self {
        Self {
            replication: args.live_replication,
            audit: args.live_audit,
            policy: args.live_policy,
        }
    }
}

impl LiveChecks {
    fn needs_zone(self) -> bool {
        self.replication || self.audit || self.policy
    }

    fn requested(self, gate_id: &str) -> bool {
        match gate_id {
            "mesh-inventory-placement" => true,
            "mesh-lifecycle-state-replication" => self.replication,
            "mesh-audit-chain-quorum" => self.audit,
            "mesh-policy-object-distribution" => self.policy,
            _ => false,
        }
    }

    // The protected endpoint has an explicit selection contract. A response
    // for one measurement cannot supply a pass for a different one.
    pub(super) fn discard_unsolicited_evidence(self, gates: &mut [MeshCutoverGate]) {
        for gate in gates {
            if !self.requested(&gate.gate_id) && gate.status == CutoverGateStatus::Green {
                gate.status = CutoverGateStatus::Skip;
                gate.measured_value = json!({
                    "telemetry_state": "unavailable",
                    "reason_code": "measurement-not-requested",
                });
            }
        }
    }
}

fn failure(kind: &str, message: &str, exit_code: CliExitCode) -> DispatchOutcome {
    DispatchOutcome {
        payload: json!({
            "status": "error", "command": "mesh", "subcommand": "cutover-gates",
            "error": { "type": kind, "message": message, "recoverable": true },
        }),
        exit_code,
    }
}

pub(super) fn prepare(
    args: &MeshCutoverGatesArgs,
    explicit_host: Option<&str>,
    targets: &MeshCutoverGateArgs,
) -> Result<Option<HostAdminClient>, DispatchOutcome> {
    if targets.min_connectors == 0 || targets.replica_count == 0 {
        return Err(failure(
            "invalid-cutover-gate-target",
            "Connector and replica count targets must both be greater than zero.",
            CliExitCode::Validation,
        ));
    }
    if args.zone.as_ref().is_some_and(|zone| zone.parse::<ZoneId>().is_err()) {
        return Err(failure(
            "invalid-zone", "--zone must be an exact zone ID such as z:work.", CliExitCode::Validation,
        ));
    }
    let checks = LiveChecks::from(args);
    if checks.needs_zone() && args.zone.is_none() {
        let kind = if checks.replication {
            "missing-replication-zone"
        } else if checks.audit {
            "missing-audit-zone"
        } else {
            "missing-policy-zone"
        };
        return Err(failure(
            kind,
            "Live replication, audit and policy measurements require an explicit --zone such as z:work.",
            CliExitCode::Validation,
        ));
    }
    if args.live_replication && targets.state_staleness_seconds == 0 {
        return Err(failure(
            "invalid-cutover-gate-target",
            "Live replication requires a positive state staleness limit in seconds.",
            CliExitCode::Validation,
        ));
    }
    if checks.audit && targets.audit_staleness_seconds == 0 {
        return Err(failure(
            "invalid-cutover-gate-target",
            "Live audit requires a positive checkpoint staleness limit in seconds.",
            CliExitCode::Validation,
        ));
    }
    if checks.policy && targets.policy_peer_count < 2 {
        return Err(failure(
            "invalid-cutover-gate-target",
            "Live policy distribution requires at least two mesh peers.",
            CliExitCode::Validation,
        ));
    }
    if !args.live_placement && !checks.needs_zone() && args.admin_token_file.is_none() {
        return Ok(None);
    }
    let host = resolve_host_config(explicit_host)
        .map_err(|_| failure("invalid-host-endpoint", "Could not resolve the selected host.", CliExitCode::Validation))?
        .ok_or_else(|| failure("missing-host-endpoint", "Live cutover measurements require a selected host.", CliExitCode::Transport))?;
    let token = mesh_inventory_credential(args.admin_token_file.as_deref()).map_err(|kind| {
        failure(kind, "Supply an owner bearer via --admin-token-file or FCP_HOST_ADMIN_BEARER_TOKEN.", CliExitCode::PolicyDenied)
    })?;
    HostAdminClient::new_with_transport(&host.endpoint, Some(token.as_str()), true)
        .map(|client| Some(client.with_response_limit(1024 * 1024)))
        .map_err(|_| failure(
            "invalid-host-endpoint",
            "Live cutover measurements require HTTPS, literal loopback HTTP, or a Unix socket with a valid read deadline.",
            CliExitCode::Validation,
        ))
}

pub(super) fn read(
    client: &HostAdminClient,
    targets: &MeshCutoverGateArgs,
    zone: Option<&str>,
    checks: LiveChecks,
) -> Result<Value> {
    let mut request = client
        .client
        .get(format!("{}{ROUTE}", client.base_url))
        .query(&[("min_connectors", targets.min_connectors), ("replica_count", targets.replica_count)]);
    if let Some(zone) = zone {
        request = request.query(&[("zone", zone)]);
    }
    // Owner credentials alone never request additional measurements.
    if checks.replication {
        request = request
            .query(&[("live_replication", true)])
            .query(&[("state_staleness_seconds", targets.state_staleness_seconds)]);
    }
    if checks.audit {
        request = request
            .query(&[("live_audit", true)])
            .query(&[("audit_staleness_seconds", targets.audit_staleness_seconds)]);
    }
    if checks.policy {
        request = request
            .query(&[("live_policy", true)])
            .query(&[("policy_peer_count", targets.policy_peer_count)]);
    }
    client.read_json(request, "GET", ROUTE)
}

// Reporting identity belongs to the responding host. Keep it outside the
// measured gate values so independent reports can have the same data hash.
pub(super) fn reporting_member(snapshot: &Value) -> Option<Value> {
    let member = snapshot.get("reporting_member")?;
    let id = member.get("node_id")?.as_str()?;
    let key = member.get("public_key_hex")?.as_str()?;
    if id.is_empty()
        || id.trim() != id
        || key.len() != 64
        || !key.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    Some(json!({ "node_id": id, "public_key_hex": key }))
}

pub(super) fn validate_snapshot(
    snapshot: &Value,
    gates: &[MeshCutoverGate],
    protected: bool,
    zone: Option<&str>,
    targets: &MeshCutoverGateArgs,
    checks: LiveChecks,
) -> Result<(), String> {
    let expected = json!(zone);
    // Legacy unscoped public snapshots can omit zone. An explicitly scoped
    // snapshot cannot provide mesh-wide evidence, even on the public route.
    let bound = snapshot.get("zone");
    if (protected || zone.is_some() || bound.is_some()) && bound != Some(&expected) {
        return Err("cutover snapshot does not match the requested zone scope".to_owned());
    }
    for gate in gates {
        let measured_zone = gate.measured_value.get("zone");
        if gate.status != CutoverGateStatus::Skip
            && (protected || zone.is_some() || measured_zone.is_some())
            && measured_zone != Some(&expected)
        {
            return Err(format!("{} measurement has the wrong zone scope", gate.gate_id));
        }
    }
    if checks.needs_zone() && (!protected || zone.is_none()) {
        return Err("selected checks require a protected, zone-scoped snapshot".to_owned());
    }
    if !protected {
        return Ok(());
    }
    // A partial count is meaningful only against the exact requested predicate.
    // Use the evaluator's contract, including zone and CLI threshold overrides.
    for requested in super::mesh_cmd::mesh_cutover_gates(targets) {
        let id = requested.gate_id.as_str();
        if !checks.requested(id) {
            continue;
        }
        let reported = gates
            .iter()
            .find(|gate| gate.gate_id == id)
            .ok_or_else(|| format!("cutover snapshot is missing {id}"))?;
        if reported.target["node_count_gte"] != 3 {
            return Err(format!("{id} does not require three observed nodes"));
        }
        let fields = requested.target.as_object().ok_or_else(|| format!("invalid {id} target"))?;
        for (field, value) in fields {
            if reported.target.get(field) != Some(value) {
                return Err(format!("{id} target does not match requested {field}"));
            }
        }
        if reported.status == CutoverGateStatus::Skip {
            continue;
        }
        let verification = match id {
            "mesh-lifecycle-state-replication" => "advancement_verified",
            "mesh-audit-chain-quorum" => "checkpoint_verified",
            "mesh-policy-object-distribution" => "verified_owner_signatures",
            _ => continue,
        };
        let measured = &reported.measured_value;
        if measured["node_count"].as_u64().is_none()
            || !measured[verification].is_boolean()
            || (reported.status == CutoverGateStatus::Green && measured[verification] != true)
        {
            return Err(format!("{id} lacks the required node or verification evidence"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh_cmd::{evaluate_direct_cutover_gates, mesh_cutover_gates};

    #[test]
    fn absent_or_malformed_observer_cannot_supply_reporting_identity() {
        let key = "ab".repeat(32);
        for observer in [
            Value::Null,
            json!({ "node_id": " ", "public_key_hex": key }),
            json!({ "node_id": "a", "public_key_hex": "ab" }),
            json!({ "node_id": "a", "public_key_hex": key.to_uppercase() }),
        ] {
            assert!(reporting_member(&json!({ "reporting_member": observer })).is_none());
        }
        let observer = json!({ "node_id": "a", "public_key_hex": key });
        assert_eq!(reporting_member(&json!({ "reporting_member": observer })), Some(observer));
    }

    #[test]
    fn protected_scope_requires_matching_snapshot_and_measurement() {
        let targets = MeshCutoverGateArgs::default();
        let mut gates = mesh_cutover_gates(&targets);
        let placement = gates.iter_mut().find(|gate| gate.gate_id == "mesh-inventory-placement").unwrap();
        placement.target["node_count_gte"] = json!(3);
        placement.status = CutoverGateStatus::Green;
        placement.measured_value["zone"] = json!("z:work");
        let check = |snapshot: Value, protected, zone| {
            validate_snapshot(&snapshot, &gates, protected, zone, &targets, LiveChecks::default())
        };
        assert!(check(json!({"zone":"z:work"}), true, Some("z:work")).is_ok());
        assert!(check(json!({"zone":"z:other"}), true, Some("z:work")).is_err());
        assert!(check(json!({"zone":"z:other"}), true, Some("z:other")).is_err());
        assert!(check(json!({}), true, None).is_err());
        assert!(check(json!({"zone":null}), true, None).is_err());
        assert!(check(json!({}), false, Some("z:work")).is_err());
    }

    #[test]
    fn live_replication_binds_each_zone_and_requires_exact_targets_and_advancement() {
        let targets = MeshCutoverGateArgs::default();
        let mut gates = mesh_cutover_gates(&targets);
        gates[0].target["node_count_gte"] = json!(3);
        gates[1].target["node_count_gte"] = json!(3);
        gates[1].status = CutoverGateStatus::Green;
        gates[1].measured_value = json!({
            "zone": "z:work",
            "advancement_verified": true,
            "telemetry_state": "available",
            "connectors_meeting_predicate": 3,
            "replica_count": 2,
            "last_replicated_seq": 42,
            "last_replicated_age_seconds": 5,
            "node_count": 3,
        });
        let snapshot = json!({"zone": "z:work"});
        let check = |rows: &[MeshCutoverGate]| {
            let checks = LiveChecks { replication: true, ..Default::default() };
            validate_snapshot(&snapshot, rows, true, Some("z:work"), &targets, checks)
        };
        assert!(check(&gates).is_ok());
        let evaluate = |rows| evaluate_direct_cutover_gates(&targets, rows)[1].status;
        assert_eq!(evaluate(gates.clone()), CutoverGateStatus::Green);
        let mut too_few = gates.clone();
        too_few[1].measured_value["node_count"] = json!(2);
        assert_eq!(evaluate(too_few), CutoverGateStatus::Red);
        for field in [
            "connectors_meeting_predicate",
            "replica_count",
            "last_replicated_age_seconds_lte",
            "node_count_gte",
        ] {
            let mut invalid = gates.clone();
            invalid[1].target.as_object_mut().unwrap().remove(field);
            assert!(check(&invalid).is_err(), "missing {field}");
            invalid[1].target[field] = json!(99);
            assert!(check(&invalid).is_err(), "wrong {field}");
        }
        for index in 0..gates.len() {
            let mut invalid = gates.clone();
            invalid[index].status = CutoverGateStatus::Red;
            invalid[index].measured_value["zone"] = json!("z:other");
            assert!(check(&invalid).is_err(), "wrong zone on gate {index}");
        }
        gates[1].measured_value = json!({"zone": "z:work"});
        assert!(check(&gates).is_err());
        for invalid in [json!(false), json!("true"), Value::Null] {
            gates[1].measured_value["advancement_verified"] = invalid;
            assert!(check(&gates).is_err());
        }
        gates[1].status = CutoverGateStatus::Skip;
        assert!(check(&gates).is_ok());
    }

    #[test]
    fn live_audit_and_policy_bind_targets_scope_and_authentication() {
        let targets = MeshCutoverGateArgs::default();
        let checks = LiveChecks { audit: true, policy: true, ..Default::default() };
        let snapshot = json!({"zone": "z:work"});
        let mut gates = mesh_cutover_gates(&targets);
        for gate in &mut gates {
            gate.target["node_count_gte"] = json!(3);
        }
        gates[2].status = CutoverGateStatus::Green;
        gates[2].measured_value = json!({
            "telemetry_state": "available", "zone": "z:work", "node_count": 3,
            "quorum_signed_checkpoints": 1, "quorum_signers": 2,
            "checkpoint_age_seconds": 60, "checkpoint_verified": true
        });
        gates[3].status = CutoverGateStatus::Green;
        gates[3].measured_value = json!({
            "telemetry_state": "available", "zone": "z:work", "node_count": 3,
            "peer_count": 2, "verified_owner_signatures": true
        });
        let validate = |rows: &[MeshCutoverGate], protected| {
            validate_snapshot(&snapshot, rows, protected, Some("z:work"), &targets, checks)
        };
        assert!(validate(&gates, true).is_ok());
        assert!(validate(&gates, false).is_err());
        for (index, verification) in [(2, "checkpoint_verified"), (3, "verified_owner_signatures")] {
            for field in gates[index].target.as_object().unwrap().keys() {
                let mut invalid = gates.clone();
                invalid[index].target.as_object_mut().unwrap().remove(field);
                assert!(validate(&invalid, true).is_err(), "missing {field}");
                invalid[index].target[field.as_str()] = json!(99);
                assert!(validate(&invalid, true).is_err(), "wrong {field}");
            }
            for (field, value) in [
                ("zone", json!("z:private")),
                ("node_count", json!("3")),
                (verification, json!(false)),
                (verification, json!("true")),
                (verification, Value::Null),
            ] {
                let mut invalid = gates.clone();
                invalid[index].measured_value[field] = value;
                assert!(validate(&invalid, true).is_err(), "invalid {field}");
            }
            let mut declined = gates.clone();
            declined[index].status = CutoverGateStatus::Skip;
            declined[index].measured_value = json!({"telemetry_state":"unavailable"});
            assert!(validate(&declined, true).is_ok());
        }
        let evaluated = evaluate_direct_cutover_gates(&targets, gates.clone());
        assert!(evaluated[2..].iter().all(|gate| gate.status == CutoverGateStatus::Green));
        let audit_only = LiveChecks { audit: true, ..Default::default() };
        audit_only.discard_unsolicited_evidence(&mut gates);
        assert_eq!(gates[2].status, CutoverGateStatus::Green);
        assert_eq!(gates[3].status, CutoverGateStatus::Skip);
    }

    #[test]
    fn protected_placement_requires_exact_target_and_three_measured_nodes() {
        let targets = MeshCutoverGateArgs { min_connectors: 5, replica_count: 2, ..MeshCutoverGateArgs::default() };
        let mut placement = mesh_cutover_gates(&targets).into_iter()
            .find(|gate| gate.gate_id == "mesh-inventory-placement").unwrap();
        placement.status = CutoverGateStatus::Green;
        placement.target["node_count_gte"] = json!(3);
        placement.measured_value = json!({
            "telemetry_state": "available",
            "zone": null,
            "connectors_meeting_predicate": 5,
            "placement.has_mesh_replica": true,
            "placement.replica_count": 2,
            "node_count": 2
        });
        let snapshot = json!({"zone":null});
        for (field, wrong_value) in [
            ("connectors_meeting_predicate", json!(2)),
            ("placement.replica_count", json!(1)),
            ("placement.has_mesh_replica", json!(false)),
            ("node_count_gte", json!(1)),
        ] {
            let mut invalid = placement.clone();
            invalid.target.as_object_mut().unwrap().remove(field);
            assert!(validate_snapshot(&snapshot, std::slice::from_ref(&invalid), true, None, &targets, LiveChecks::default()).is_err(), "missing {field}");
            invalid.target[field] = wrong_value;
            assert!(validate_snapshot(&snapshot, &[invalid], true, None, &targets, LiveChecks::default()).is_err(), "mismatched {field}");
        }
        assert!(validate_snapshot(&snapshot, std::slice::from_ref(&placement), true, None, &targets, LiveChecks::default()).is_ok());
        let evaluated = evaluate_direct_cutover_gates(&targets, vec![placement]);
        let placement = evaluated.iter().find(|gate| gate.gate_id == "mesh-inventory-placement").unwrap();
        assert_eq!(placement.status, CutoverGateStatus::Red);
    }
}
