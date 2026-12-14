#!/usr/bin/env bash
# Exercise both proof entry points with controlled CLI output; no host is contacted.
set -euo pipefail

dir="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
stub="$work/fwc"

cat > "$stub" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == --json && "$2" == --host && "$4" == mesh && "$5" == cutover-gates ]]
host="$3"
live=false
if [[ "${6:-}" == "--live-placement" ]]; then live=true; fi
[[ "$live" == "$EXPECT_LIVE" ]]
printf '%s\n' "$host" >> "$CALLS"
ordinal="${host##*:}"
ordinal="${ordinal: -1}"
if [[ "$FIXTURE" == scoped-* ]]; then
  [[ "${*:6}" == "--live-placement --live-replication --live-audit --live-policy --zone z:work" ]]
fi
payload="$(jq -n --arg ordinal "$ordinal" --arg mode "$FIXTURE" --argjson live "$live" '
  {
    status: "ok", command: "mesh", subcommand: "cutover-gates",
    schema_version: (if $live then "1.3.0" else "1.2.0" end),
    overall_status: "green", gate_count: 4, red_gate_ids: [], data_hash: ("sha256:" + "a" * 64),
    gates: (["mesh-inventory-placement", "mesh-lifecycle-state-replication",
      "mesh-audit-chain-quorum", "mesh-policy-object-distribution"] | map({gate_id: ., status: "green"})),
    live_telemetry: {source: "host-admin-api", state: "reachable",
      reason_code: "direct-cutover-telemetry-available", direct_gate_telemetry_available: true}
  }
  | if $live then .live_telemetry.reporting_member = {
      node_id: ("node-" + $ordinal), public_key_hex: ($ordinal * 64)
    } else . end
  | if $ordinal != "3" then .
    elif $mode == "duplicate-gate" then .gates[3] = .gates[0]
    elif $mode == "extra-gate" then .gates += [{gate_id:"unexpected", status:"skip"}]
    elif $mode == "missing-gate" then del(.gates[0])
    elif $mode == "missing-hash" then del(.data_hash)
    elif $mode == "invalid-hash" then .data_hash = "sha256:abc"
    elif $mode == "divergent-hash" then .data_hash = ("sha256:" + "b" * 64)
    elif $mode == "string-evidence" then .live_telemetry.direct_gate_telemetry_available = "true"
    elif $mode == "duplicate-node" then .live_telemetry.reporting_member.node_id = "node-1"
    elif $mode == "duplicate-key" then .live_telemetry.reporting_member.public_key_hex = ("1" * 64)
    elif $mode == "missing-observer" then del(.live_telemetry.reporting_member)
    else . end')"
if [[ "$FIXTURE" != scoped-* ]]; then
  printf "%s\n" "$payload"
  exit
fi
payload="$(jq --argjson age "$ordinal" --arg mode "$FIXTURE" '
  .targets = {min_connectors:3, replica_count:2, state_staleness_seconds:60,
              audit_staleness_seconds:60, policy_peer_count:2}
  | .gates[0].target = {connectors_meeting_predicate:3, "placement.replica_count":2, "placement.has_mesh_replica":true}
  | .gates[1].target = {connectors_meeting_predicate:3, replica_count:2, last_replicated_age_seconds_lte:60}
  | .gates[2].target = {quorum_signed_checkpoints:1, quorum_signers:2, checkpoint_age_seconds_lte:60}
  | .gates[3].target = {peer_count:2, verified_owner_signatures:true}
  | .gates[] |= (.target.node_count_gte = 3
     | .measured_value = (.target + {zone:"z:work", telemetry_state:"available", node_count:3})
     | del(.measured_value.node_count_gte, .measured_value.last_replicated_age_seconds_lte,
           .measured_value.checkpoint_age_seconds_lte))
  | .gates[1].measured_value += {last_replicated_age_seconds:$age, last_replicated_seq:42, advancement_verified:true}
  | .gates[2].measured_value += {checkpoint_age_seconds:($age+1), checkpoint_verified:true}
  | .gates[3].measured_value.owner_signature_age_seconds = ($age+100)
  | if $mode == "scoped-weak-target" then .gates[2].target.quorum_signers = 1
    elif $mode == "scoped-self-witness" then .gates[2].measured_value.quorum_signers = 3
    elif $age != 3 then .
    elif $mode == "scoped-state-stale" then .gates[1].measured_value.last_replicated_age_seconds = 61
    elif $mode == "scoped-audit-stale" then .gates[2].measured_value.checkpoint_age_seconds = 61
    elif $mode == "scoped-sequence" then .gates[1].measured_value.last_replicated_seq = 43
    elif $mode == "scoped-zone" then .gates[3].measured_value.zone = "z:private"
    elif $mode == "scoped-unsigned" then .gates[3].measured_value.verified_owner_signatures = false
    elif $mode == "scoped-duplicate" then .live_telemetry.reporting_member.node_id = "node-1"
    else . end' <<<"$payload")"
opts=-c
if [[ "$ordinal" == 2 ]]; then opts=-cS; fi
hash_input="$(jq "$opts" "{schema_version, overall_status, red_gate_ids, targets, gates}" <<<"$payload")"
if [[ "$FIXTURE" == scoped-bad-hash ]]; then hash_input="unrelated"; fi
digest="$(printf "%s" "$hash_input" | sha256sum | awk "{print \$1}")"
jq --arg digest "sha256:$digest" ".data_hash = \$digest" <<<"$payload"
STUB
chmod +x "$stub"

hosts='http://127.0.0.1:9101,http://127.0.0.1:9102,http://127.0.0.1:9103'
check() {
  local entry="$1" mode="$2" live="$3" expected="$4"
  local selected_hosts="$hosts" output="$work/${entry%.sh}-$mode-$live"
  local rc=0 args=()
  if [[ "$live" == true ]]; then args+=(--live-placement); fi
  if [[ "$mode" == scoped-* ]]; then
    args=(--zone z:work --live-audit --live-policy --live-replication)
  elif [[ "$mode" == missing-zone ]]; then
    args=(--live-audit)
  fi
  if [[ "$mode" == duplicate-endpoint ]]; then
    selected_hosts='http://127.0.0.1:9101,tcp://127.0.0.1:9101/,http://127.0.0.1:9103'
  fi
  CALLS="$output.calls" FIXTURE="$mode" EXPECT_LIVE="$live" FWC_CMD="$stub" FWC_BIN="$stub" \
    bash "$dir/$entry" --hosts "$selected_hosts" --out-root "$output" "${args[@]}" \
      > "$output.log" 2>&1 || rc=$?
  if [[ "$rc" != "$expected" ]]; then
    cat "$output.log" >&2
    echo "$entry $mode live=$live: expected exit $expected, got $rc" >&2
    return 1
  fi
  if [[ "$mode" == duplicate-endpoint || "$mode" == missing-zone ]]; then
    [[ ! -s "$output.calls" ]]
  elif [[ "$expected" == 0 ]]; then
    jq -e '.status == "pass" or .status == "passed"' "$output/summary.json" >/dev/null
  else
    jq -e '.status == "fail" or .status == "failed"' "$output/summary.json" >/dev/null
  fi
  printf 'ok %s %s live=%s\n' "$entry" "$mode" "$live"
}

for entry in cutover_gates_3node.sh mesh_cutover_gates_3node.sh; do
  check "$entry" valid false 0
  check "$entry" valid true 0
  check "$entry" duplicate-endpoint false 2
  for mode in duplicate-gate extra-gate missing-gate missing-hash invalid-hash divergent-hash string-evidence; do
    check "$entry" "$mode" false 1
  done
  for mode in duplicate-node duplicate-key missing-observer; do
    check "$entry" "$mode" true 1
  done
done

entry=mesh_cutover_gates_3node.sh
check "$entry" missing-zone true 2
check "$entry" scoped-valid true 0
output="$work/${entry%.sh}-scoped-valid-true"
jq -e '.zone == "z:work" and .agreed_data_hash == null and (.agreed_evidence_hash | startswith("sha256:"))
  and ([.hosts[].data_hash] | unique | length) == 3
  and ([.hosts[].evidence_hash] | unique) == [.agreed_evidence_hash]' "$output/summary.json" >/dev/null
for mode in scoped-bad-hash scoped-state-stale scoped-audit-stale scoped-sequence scoped-zone scoped-unsigned scoped-weak-target scoped-duplicate scoped-self-witness; do
  check "$entry" "$mode" true 1
done
