# Common checks for the two live three-node cutover proof entry points.

cutover_distinct_endpoints() {
  jq -ne --args '
    def endpoint_key:
      if startswith("unix://") then sub("^unix://"; "")
      elif startswith("/") then .
      else
        (if startswith("tcp://") then sub("^tcp://"; "http://")
         elif contains("://") then . else "http://" + . end)
        | capture("^(?<scheme>[^:]+)://(?<authority>[^/]+)(?<path>/.*)?$")
        | (.authority | ascii_downcase) as $authority
        | .scheme + "://" +
          (if .scheme == "http" then ($authority | sub(":80$"; ""))
           elif .scheme == "https" then ($authority | sub(":443$"; ""))
           else $authority end) + ((.path // "") | sub("/+$"; ""))
      end;
    $ARGS.positional as $hosts
    | ($hosts | map(endpoint_key) | unique | length) == ($hosts | length)
  ' "$@" >/dev/null
}

# Return a bounded verdict for exactly one CLI report. Any unreadable or
# malformed output is a failed probe and still belongs in the run summary.
cutover_report() {
  local payload="$1" protected="$2"
  jq -cs --argjson protected "$protected" '
    def sha256: type == "string" and test("\\Asha256:[0-9a-f]{64}\\z");
    def member:
      type == "object"
      and (.node_id | type == "string" and length > 0 and (. == gsub("^\\s+|\\s+$"; "")))
      and (.public_key_hex | type == "string" and test("\\A[0-9a-f]{64}\\z"));
    def gate_ids: [
      "mesh-audit-chain-quorum", "mesh-inventory-placement",
      "mesh-lifecycle-state-replication", "mesh-policy-object-distribution"
    ];
    (if length == 1 and (.[0] | type) == "object" then .[0] else {} end)
    | (if (.gates | type) == "array" then [.gates[] | select(type == "object")] else [] end) as $gates
    | (if (.live_telemetry | type) == "object" then .live_telemetry else {} end) as $live
    | (if .schema_version != "1.2.0" and .schema_version != "1.3.0" then "unexpected-schema-version"
       elif .status != "ok" or .command != "mesh" or .subcommand != "cutover-gates" then "unexpected-command-report"
       elif .overall_status != "green" then "overall-not-green"
       elif .red_gate_ids != [] or .gate_count != 4 or (.gates | type) != "array"
           or (.gates | length) != 4 or ($gates | map(.gate_id) | sort) != gate_ids
           or any($gates[]; .status != "green") then "not-all-gates-green"
       elif $live.source != "host-admin-api" or $live.state != "reachable"
           or $live.reason_code != "direct-cutover-telemetry-available"
           or $live.direct_gate_telemetry_available != true then "direct-telemetry-unavailable"
       elif (.data_hash | sha256 | not) then "invalid-data-hash"
       elif $protected and ($live.reporting_member | member | not) then "missing-reporting-member"
       else null end) as $reason
    | {
        reason: $reason, schema_version, overall_status, data_hash,
        gate_count: (.gate_count | if type == "number" then . else 0 end),
        green_count: ([$gates[] | select(.status == "green")] | length),
        direct_gate_telemetry_available: ($live.direct_gate_telemetry_available == true),
        gate_statuses: [$gates[] | {gate_id, status}]
      }
      + (if $reason != null then {live_telemetry: $live} else {} end)
      + (if $protected and ($live.reporting_member | member) then
           {reporting_member: ($live.reporting_member | {node_id, public_key_hex})}
         else {} end)
  ' "$payload" 2>/dev/null || printf '%s\n' '{"reason":"invalid-report","gate_count":0,"green_count":0,"direct_gate_telemetry_available":false,"gate_statuses":[]}'
}

# A member signing key and its node ID can each count only once. Call after
# every individual report has supplied a valid member.
cutover_distinct_observers() {
  jq -se '
    length as $count
    | (map(.reporting_member.node_id) | unique | length) == $count
      and (map(.reporting_member.public_key_hex) | unique | length) == $count
  ' "$@" >/dev/null
}
