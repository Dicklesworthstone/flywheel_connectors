#!/usr/bin/env bash
# Validate mesh cutover gates against three live fcp-host endpoints.
#
# This harness is intentionally live-only for green proof: it does not start
# hosts, does not synthesize telemetry, and does not treat missing endpoints as
# success. Use --dry-run to write the planned evidence bundle without probing.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
source "${SCRIPT_DIR}/mesh_cutover_proof.sh"
SCRIPT_NAME="mesh_cutover_gates_3node"
SCHEMA_VERSION="fcp-mesh-cutover-gates-3node/v1"

RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT_ROOT="${OUT_ROOT:-}"
HOSTS_CSV="${FCP_CUTOVER_GATE_HOSTS:-}"
DRY_RUN=false
LIVE_PLACEMENT=false
LIVE_REPLICATION=false
LIVE_AUDIT=false
LIVE_POLICY=false
ZONE=""
PLACEMENT_ARGS=()

usage() {
  cat <<'EOF'
Usage: scripts/e2e/mesh_cutover_gates_3node.sh [options]

Validates `fwc --host <endpoint> mesh cutover-gates --json` against a
three-node live mesh. The run passes only when each supplied host reports all
four stable cutover gates green. Legacy probes require identical data_hash
values. Zone probes verify each data_hash and compare all gate evidence except
observation ages, which must independently meet the freshness limits.

Options:
  --hosts <csv>       Comma-separated fcp-host endpoints. Requires at least 3.
                      Env fallback: FCP_CUTOVER_GATE_HOSTS.
  --live-placement      Query owner-protected placement on each selected host using
                        FCP_HOST_ADMIN_BEARER_TOKEN.
  --live-replication    Measure advancing state replicas. Requires --zone.
  --live-audit          Measure witnessed audit checkpoints. Requires --zone.
  --live-policy         Measure signed policy distribution. Requires --zone.
  --zone <id>           Select one zone (e.g. z:work) for owner-protected probes.
                        Use all three measurements for a complete live proof.
  --run-id <id>       Stable run id. Env fallback: RUN_ID.
  --out-root <path>   Evidence root. Env fallback: OUT_ROOT.
  --dry-run           Write a planned bundle without contacting hosts.
  -h, --help          Show this help.
EOF
}

now_iso() { date -u +%Y-%m-%dT%H:%M:%SZ; }

now_ms() {
  local now
  now="$(date +%s%3N 2>/dev/null || true)"
  if [[ -z "${now}" || "${now}" == *N ]]; then
    now="$(date +%s)000"
  fi
  printf '%s' "${now}"
}

hash_value() {
  local value="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "${value}" | sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s' "${value}" | shasum -a 256 | awk '{print $1}'
  else
    printf '%s' "${value}" | openssl dgst -sha256 | awk '{print $NF}'
  fi
}

run_fwc() {
  if [[ -n "${FWC_BIN:-}" ]]; then
    "${FWC_BIN}" "$@"
  elif command -v fwc >/dev/null 2>&1; then
    fwc "$@"
  else
    (cd "${REPO_ROOT}" && cargo run -q -p fwc -- "$@")
  fi
}

# Rebuild fwc's hash input. serde_json can use sorted or insertion-order maps
# depending on the resolved feature set. Both include the unmodified ages.
live_evidence() {
  local payload="$1" reported="$2" raw canonical
  raw="$(jq -ce '{schema_version, overall_status, red_gate_ids, targets, gates}' "$payload")" || return 1
  if [[ "sha256:$(hash_value "$raw")" != "$reported" ]]; then
    canonical="$(jq -cS . <<<"$raw")" || return 1
    [[ "sha256:$(hash_value "$canonical")" == "$reported" ]] || return 1
  fi

  # The harness invokes fwc with the default targets. Check these before
  # comparing evidence, so a consistently weakened predicate cannot pass.
  jq -ceS --arg zone "$ZONE" '
    def minimum($n): type == "number" and floor == . and . >= $n;
    def fresh: minimum(0) and . <= 60;
    def valid:
      .target as $t | .measured_value as $m
      | $t.node_count_gte == 3 and ($m.node_count | minimum(3))
        and $m.telemetry_state == "available" and $m.zone == $zone
        and (if .gate_id == "mesh-inventory-placement" then
          $t.connectors_meeting_predicate == 3 and $t["placement.replica_count"] == 2
          and $t["placement.has_mesh_replica"] == true
          and ($m.connectors_meeting_predicate | minimum(3))
          and ($m["placement.replica_count"] | minimum(2)) and $m["placement.has_mesh_replica"] == true
        elif .gate_id == "mesh-lifecycle-state-replication" then
          $t.connectors_meeting_predicate == 3 and $t.replica_count == 2
          and $t.last_replicated_age_seconds_lte == 60
          and ($m.connectors_meeting_predicate | minimum(3)) and ($m.replica_count | minimum(2))
          and ($m.last_replicated_seq | minimum(1)) and $m.advancement_verified == true
          and ($m.last_replicated_age_seconds | fresh)
        elif .gate_id == "mesh-audit-chain-quorum" then
          $t.quorum_signed_checkpoints == 1 and $t.quorum_signers == 2
          and $t.checkpoint_age_seconds_lte == 60 and ($m.checkpoint_age_seconds | fresh)
          and ($m.quorum_signed_checkpoints | minimum(1)) and ($m.quorum_signers | minimum(2))
          and $m.quorum_signers < $m.node_count and $m.checkpoint_verified == true
        elif .gate_id == "mesh-policy-object-distribution" then
          $t.peer_count == 2 and $t.verified_owner_signatures == true
          and ($m.peer_count | minimum(2)) and $m.peer_count < $m.node_count
          and $m.verified_owner_signatures == true
          and ($m.owner_signature_age_seconds == null or ($m.owner_signature_age_seconds | minimum(0)))
        else false end);
    select(.schema_version == "1.3.0" and .targets == {
      min_connectors:3, replica_count:2, state_staleness_seconds:60,
      audit_staleness_seconds:60, policy_peer_count:2
    } and all(.gates[]; valid))
    | .gates |= map(
        if .gate_id == "mesh-lifecycle-state-replication" then del(.measured_value.last_replicated_age_seconds)
        elif .gate_id == "mesh-audit-chain-quorum" then del(.measured_value.checkpoint_age_seconds)
        elif .gate_id == "mesh-policy-object-distribution" and .measured_value.owner_signature_age_seconds != null
          then .measured_value.owner_signature_age_seconds = "observed"
        else . end)
  ' <<<"$raw"
}

record_log() {
  local step="$1" result="$2" duration_ms="$3" details_json="$4"
  jq -c -n \
    --arg timestamp "$(now_iso)" \
    --arg script "${SCRIPT_NAME}" \
    --arg step "${step}" \
    --arg correlation_id "${RUN_ID}" \
    --argjson duration_ms "${duration_ms}" \
    --arg result "${result}" \
    --argjson details "${details_json}" \
    '{
      timestamp: $timestamp,
      log_version: "v1",
      script: $script,
      step: $step,
      correlation_id: $correlation_id,
      duration_ms: $duration_ms,
      result: $result,
      details: $details
    }' >> "${LOG_JSONL}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hosts)
      HOSTS_CSV="${2:-}"
      shift 2
      ;;
    --run-id)
      RUN_ID="${2:-}"
      shift 2
      ;;
    --out-root)
      OUT_ROOT="${2:-}"
      shift 2
      ;;
    --live-placement)
      LIVE_PLACEMENT=true
      shift
      ;;
    --live-replication) LIVE_REPLICATION=true; shift ;;
    --live-audit) LIVE_AUDIT=true; shift ;;
    --live-policy) LIVE_POLICY=true; shift ;;
    --zone)
      if [[ "${2:-}" != z:?* || -n "$ZONE" ]]; then
        echo "Supply one explicit --zone such as z:work." >&2
        exit 2
      fi
      ZONE="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$LIVE_REPLICATION" == true || "$LIVE_AUDIT" == true || "$LIVE_POLICY" == true ]]; then
  if [[ -z "$ZONE" ]]; then
    echo "Live replication, audit and policy require --zone." >&2
    exit 2
  fi
fi
if [[ -n "$ZONE" ]]; then LIVE_PLACEMENT=true; fi
if [[ "$LIVE_PLACEMENT" == true ]]; then PLACEMENT_ARGS+=(--live-placement); fi
if [[ "$LIVE_REPLICATION" == true ]]; then PLACEMENT_ARGS+=(--live-replication); fi
if [[ "$LIVE_AUDIT" == true ]]; then PLACEMENT_ARGS+=(--live-audit); fi
if [[ "$LIVE_POLICY" == true ]]; then PLACEMENT_ARGS+=(--live-policy); fi
if [[ -n "$ZONE" ]]; then PLACEMENT_ARGS+=(--zone "$ZONE"); fi

if [[ -z "${OUT_ROOT}" ]]; then
  OUT_ROOT="${REPO_ROOT}/artifacts/mesh-cutover-gates/3node/${RUN_ID}"
fi

mkdir -p "${OUT_ROOT}/hosts"
LOG_JSONL="${LOG_JSONL:-${OUT_ROOT}/mesh_cutover_gates_3node.jsonl}"
SUMMARY_JSON="${OUT_ROOT}/summary.json"
MANIFEST_JSON="${OUT_ROOT}/manifest.json"
REPLAY_SH="${OUT_ROOT}/replay.sh"
: > "${LOG_JSONL}"

if ! command -v jq >/dev/null 2>&1; then
  echo "Missing required command: jq" >&2
  exit 2
fi

IFS=',' read -r -a RAW_HOSTS <<< "${HOSTS_CSV}"
HOSTS=()
for host in "${RAW_HOSTS[@]}"; do
  host="${host#"${host%%[![:space:]]*}"}"
  host="${host%"${host##*[![:space:]]}"}"
  if [[ -n "${host}" ]]; then
    HOSTS+=("${host}")
  fi
done

if [[ "${DRY_RUN}" == "true" ]]; then
  host_count="${#HOSTS[@]}"
  jq -n \
    --arg schema_version "${SCHEMA_VERSION}" \
    --arg run_id "${RUN_ID}" \
    --arg status "planned" \
    --argjson probe_args "$(jq -n --args '$ARGS.positional' -- "${PLACEMENT_ARGS[@]}")" \
    --argjson host_count "${host_count}" \
    '{
      schema_version: $schema_version,
      run_id: $run_id,
      status: $status,
      host_count: $host_count,
      required_hosts: 3,
      probe_args: $probe_args,
      proof_contract: (if $probe_args | index("--zone") then
        "Three distinct observers must agree on all four green gates with verified hashes and independently fresh measurements."
        else "At least three live host endpoints must report four green gates and the same data_hash." end)
    }' > "${SUMMARY_JSON}"
  record_log "plan" "pass" 0 "$(jq -c '.' "${SUMMARY_JSON}")"
  printf 'planned: %s\n' "${SUMMARY_JSON}"
  exit 0
fi

if [[ "${#HOSTS[@]}" -lt 3 ]]; then
  details="$(jq -n \
    --arg reason "missing-hosts" \
    --argjson host_count "${#HOSTS[@]}" \
    '{reason: $reason, host_count: $host_count, required_hosts: 3}')"
  record_log "preflight" "fail" 0 "${details}"
  echo "Expected at least three host endpoints via --hosts or FCP_CUTOVER_GATE_HOSTS." >&2
  exit 2
fi

if ! cutover_distinct_endpoints "${HOSTS[@]}"; then
  record_log "preflight" "fail" 0 '{"reason":"duplicate-host-endpoints"}'
  echo "Every supplied host endpoint must be distinct." >&2
  exit 2
fi

start_ms="$(now_ms)"
host_summaries=()
expected_data_hash=""
expected_evidence_hash=""
failures=0

for index in "${!HOSTS[@]}"; do
  host="${HOSTS[$index]}"
  ordinal=$((index + 1))
  host_hash="sha256:$(hash_value "${host}")"
  output_path="${OUT_ROOT}/hosts/host_${ordinal}.json"
  host_start_ms="$(now_ms)"

  if ! run_fwc --json --host "${host}" mesh cutover-gates "${PLACEMENT_ARGS[@]}" > "${output_path}"; then
    failures=$((failures + 1))
    elapsed=$(( $(now_ms) - host_start_ms ))
    details="$(jq -n \
      --arg host_hash "${host_hash}" \
      --arg output_path "${output_path}" \
      '{host_hash: $host_hash, output_path: $output_path, reason: "fwc-command-failed"}')"
    record_log "probe-host-${ordinal}" "fail" "${elapsed}" "${details}"
    host_summaries+=("${details}")
    continue
  fi

  report="$(cutover_report "${output_path}" "${LIVE_PLACEMENT}")"
  reason="$(jq -r '.reason // empty' <<<"${report}")"
  data_hash="$(jq -r '.data_hash // empty' <<<"${report}")"
  if [[ -z "$reason" && -n "$ZONE" ]]; then
    if [[ "$LIVE_REPLICATION" != true || "$LIVE_AUDIT" != true || "$LIVE_POLICY" != true ]]; then
      reason="incomplete-live-probe"
    elif evidence="$(live_evidence "$output_path" "$data_hash")"; then
      evidence_hash="sha256:$(hash_value "$evidence")"
      report="$(jq -c --arg hash "$evidence_hash" '. + {evidence_hash:$hash}' <<<"$report")"
      if [[ -z "$expected_evidence_hash" ]]; then
        expected_evidence_hash="$evidence_hash"
      elif [[ "$evidence_hash" != "$expected_evidence_hash" ]]; then
        reason="live-evidence-mismatch"
      fi
    else
      reason="invalid-live-evidence"
    fi
  elif [[ -z "${reason}" ]]; then
    if [[ -z "${expected_data_hash}" ]]; then
      expected_data_hash="${data_hash}"
    elif [[ "${data_hash}" != "${expected_data_hash}" ]]; then
      reason="data-hash-mismatch"
    fi
  fi

  host_status="pass"
  if [[ -n "${reason}" ]]; then
    host_status="fail"
    failures=$((failures + 1))
  fi

  elapsed=$(( $(now_ms) - host_start_ms ))
  details="$(jq -c --arg host_hash "${host_hash}" --arg output "${output_path}" \
    --arg reason "${reason}" \
    'del(.gate_statuses, .live_telemetry) + {host_hash: $host_hash, output_path: $output,
      reason: (if $reason == "" then null else $reason end)}' <<<"${report}")"
  record_log "probe-host-${ordinal}" "${host_status}" "${elapsed}" "${details}"
  host_summaries+=("${details}")
done

if [[ "${failures}" -eq 0 && "${LIVE_PLACEMENT}" == "true" ]] &&
    ! printf '%s\n' "${host_summaries[@]}" | cutover_distinct_observers; then
  record_log "reporting-members" "fail" 0 '{"reason":"duplicate-reporting-member"}'
  failures=$((failures + 1))
fi

total_elapsed_ms=$(( $(now_ms) - start_ms ))
if [[ "${failures}" -eq 0 ]]; then
  status="pass"
else
  status="fail"
fi

printf '%s\n' "${host_summaries[@]}" | jq -s \
  --arg schema_version "${SCHEMA_VERSION}" \
  --arg run_id "${RUN_ID}" \
  --arg status "${status}" \
  --arg zone "$ZONE" \
  --arg evidence_hash "$expected_evidence_hash" \
  --argjson host_count "${#HOSTS[@]}" \
  --argjson failures "${failures}" \
  --argjson duration_ms "${total_elapsed_ms}" \
  '{
    schema_version: $schema_version,
    run_id: $run_id,
    status: $status,
    host_count: $host_count,
    required_hosts: 3,
    failures: $failures,
    duration_ms: $duration_ms,
    agreed_data_hash: (if $failures == 0 and (map(.data_hash) | unique | length) == 1 then .[0].data_hash else null end),
    hosts: .
  } + (if $zone == "" then {} else {
    zone: $zone, comparison_mode: "verified-gates-excluding-ages",
    agreed_evidence_hash: (if $failures == 0 then $evidence_hash else null end)
  } end)' > "${SUMMARY_JSON}"

jq -n \
  --arg schema_version "${SCHEMA_VERSION}" \
  --arg run_id "${RUN_ID}" \
  --arg summary "${SUMMARY_JSON}" \
  --arg log_jsonl "${LOG_JSONL}" \
  --arg replay "${REPLAY_SH}" \
  '{
    schema_version: $schema_version,
    run_id: $run_id,
    artifacts: {
      summary: $summary,
      log_jsonl: $log_jsonl,
      replay: $replay
    }
  }' > "${MANIFEST_JSON}"

{
  printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail'
  declare -p PLACEMENT_ARGS
  cat <<'EOF'
: "${FCP_CUTOVER_GATE_HOSTS:?set comma-separated live fcp-host endpoints}"
bash scripts/e2e/mesh_cutover_gates_3node.sh \
  --hosts "${FCP_CUTOVER_GATE_HOSTS}" \
  --out-root "${OUT_ROOT:-artifacts/mesh-cutover-gates/3node/replay}" "${PLACEMENT_ARGS[@]}"
EOF
} > "${REPLAY_SH}"
chmod +x "${REPLAY_SH}"

if [[ "${status}" != "pass" ]]; then
  echo "mesh cutover gates 3-node proof failed: ${SUMMARY_JSON}" >&2
  exit 1
fi

printf 'pass: %s\n' "${SUMMARY_JSON}"
