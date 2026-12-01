//! Owner-protected inventory placement evidence for the mesh cutover evaluator.

use anyhow::Result;
use serde_json::{Value, json};

use super::mesh_cmd::{CutoverGateStatus, MeshCutoverGate, MeshCutoverGateArgs};
use super::{
    CliExitCode, DispatchOutcome, HostAdminClient, MeshCutoverGatesArgs, ZoneId,
    mesh_inventory_credential, resolve_host_config,
};

const ROUTE: &str = "/rpc/admin/mesh/cutover-gates";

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
    if !args.live_placement && args.admin_token_file.is_none() {
        return Ok(None);
    }
    let host = resolve_host_config(explicit_host)
        .map_err(|_| failure("invalid-host-endpoint", "Could not resolve the selected host.", CliExitCode::Validation))?
        .ok_or_else(|| failure("missing-host-endpoint", "Live placement requires a selected host.", CliExitCode::Transport))?;
    let token = mesh_inventory_credential(args.admin_token_file.as_deref()).map_err(|kind| {
        failure(kind, "Supply an owner bearer via --admin-token-file or FCP_HOST_ADMIN_BEARER_TOKEN.", CliExitCode::PolicyDenied)
    })?;
    HostAdminClient::new_with_transport(&host.endpoint, Some(token.as_str()), true)
        .map(|client| Some(client.with_response_limit(1024 * 1024)))
        .map_err(|_| failure(
            "invalid-host-endpoint",
            "Live placement requires HTTPS, literal loopback HTTP, or a Unix socket with a valid read deadline.",
            CliExitCode::Validation,
        ))
}

pub(super) fn read(
    client: &HostAdminClient,
    targets: &MeshCutoverGateArgs,
    zone: Option<&str>,
) -> Result<Value> {
    let mut request = client
        .client
        .get(format!("{}{ROUTE}", client.base_url))
        .query(&[("min_connectors", targets.min_connectors), ("replica_count", targets.replica_count)]);
    if let Some(zone) = zone {
        request = request.query(&[("zone", zone)]);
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
) -> Result<(), String> {
    let expected = json!(zone);
    // Legacy unscoped public snapshots can omit zone. An explicitly scoped
    // snapshot cannot provide mesh-wide evidence, even on the public route.
    let bound = snapshot.get("zone");
    if (protected || zone.is_some() || bound.is_some()) && bound != Some(&expected) {
        return Err("cutover snapshot does not match the requested zone scope".to_owned());
    }
    let placement = gates
        .iter()
        .find(|gate| gate.gate_id == "mesh-inventory-placement")
        .ok_or_else(|| "cutover snapshot is missing the placement gate".to_owned())?;
    if (protected || zone.is_some())
        && placement.status != CutoverGateStatus::Skip
        && placement.measured_value.get("zone") != Some(&expected)
    {
        return Err("placement measurement does not match the requested zone scope".to_owned());
    }
    if protected {
        // The host may stop once it finds the requested number of connectors.
        // Its partial count is meaningful only for the exact predicate it echoed.
        for (field, value) in [
            ("connectors_meeting_predicate", json!(targets.min_connectors)),
            ("placement.replica_count", json!(targets.replica_count)),
            ("placement.has_mesh_replica", json!(true)),
            ("node_count_gte", json!(3)),
        ] {
            if placement.target.get(field) != Some(&value) {
                return Err(format!("protected placement target does not match requested {field}"));
            }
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
        let check = |snapshot: Value, protected, zone| validate_snapshot(&snapshot, &gates, protected, zone, &targets);
        assert!(check(json!({"zone":"z:work"}), true, Some("z:work")).is_ok());
        assert!(check(json!({"zone":"z:other"}), true, Some("z:work")).is_err());
        assert!(check(json!({"zone":"z:other"}), true, Some("z:other")).is_err());
        assert!(check(json!({}), true, None).is_err());
        assert!(check(json!({"zone":null}), true, None).is_err());
        assert!(check(json!({}), false, Some("z:work")).is_err());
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
            assert!(validate_snapshot(&snapshot, std::slice::from_ref(&invalid), true, None, &targets).is_err(), "missing {field}");
            invalid.target[field] = wrong_value;
            assert!(validate_snapshot(&snapshot, &[invalid], true, None, &targets).is_err(), "mismatched {field}");
        }
        assert!(validate_snapshot(&snapshot, std::slice::from_ref(&placement), true, None, &targets).is_ok());
        let evaluated = evaluate_direct_cutover_gates(&targets, vec![placement]);
        let placement = evaluated.iter().find(|gate| gate.gate_id == "mesh-inventory-placement").unwrap();
        assert_eq!(placement.status, CutoverGateStatus::Red);
    }
}
