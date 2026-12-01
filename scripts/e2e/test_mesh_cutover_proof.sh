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
jq -n --arg ordinal "$ordinal" --arg mode "$FIXTURE" --argjson live "$live" '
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
    else . end'
STUB
chmod +x "$stub"

hosts='http://127.0.0.1:9101,http://127.0.0.1:9102,http://127.0.0.1:9103'
check() {
  local entry="$1" mode="$2" live="$3" expected="$4"
  local selected_hosts="$hosts" output="$work/${entry%.sh}-$mode-$live"
  local rc=0 args=()
  if [[ "$live" == true ]]; then args+=(--live-placement); fi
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
  if [[ "$mode" == duplicate-endpoint ]]; then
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
