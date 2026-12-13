# KYOPB V4 Lattice Review Packet

Packet id: `kyopb-review-current-head-20260511T120441Z`
Reviewed revision: `a243c6ac54b0810aeb6f611005d1a3acadba2540`
Bead: `flywheel_connectors-kyopb.1.3.1.1.6.3`

This packet is prepared for external lattice-cryptography review of the FCP V4
lattice-trapdoor delegation route. It is not an external review result and must
not be used to close the external-review bead without a qualified reviewer
attestation and finding disposition record.

## Reading Order

1. `docs/lattice_trapdoor_delegation.md`
2. `docs/lattice_primitive_route_packet_2026-05-08.md`
3. `docs/lattice_primitive_decision_2026-05-07.md`
4. `parameters/rationale.md`
5. `invariants/public_material.md`
6. `binding_rationale.md`
7. `known_limitations.md`
8. `proofs/proof_gauntlet.jsonl`
9. `proofs/postretry-summary.jsonl`
10. `evidence/*.jsonl`
11. `side_channel_redaction.md`

## Proof Caveat

`proofs/proof_gauntlet.jsonl` is the direct output from the repeatable
gauntlet script. It contains 12 passing records and then an infrastructure
failure at `cargo_clippy_host_dispatcher`: `rch` hit an SSH/rsync reset before
Cargo ran, and `RCH_REQUIRE_REMOTE=1` refused local fallback.

`proofs/postretry-summary.jsonl` records the supplemental proof: the same host
dispatcher clippy lane was rerun with `RCH_REQUIRE_REMOTE=1` on the same git
revision and passed remotely. The post-retry record also includes bash syntax,
`git diff --check`, UBS, evidence materialization, and redaction scan results.

## Packet Scope

Included:

- Formal Lean theorem and assumption identifiers.
- MP12/CHKP/GPV route rationale and implementation decision history.
- `SMALL_TEST` and `V4_REFERENCE` parameter/representation evidence.
- Public-material reconstruction and selected `A_bar` cache rationale.
- Request, operation, principal, certificate, trust-set, and request descriptor
  binding rationale.
- Replay-denial evidence.
- Host dispatcher allow/deny evidence.
- Benchmark summary and current throughput document.
- Redaction policy and redaction scan result.

Not included:

- Trapdoor coefficients.
- Preimage coefficients.
- Secret seeds.
- Expanded secret matrices.
- Raw operation or principal text.
- Private reviewer contact data.

