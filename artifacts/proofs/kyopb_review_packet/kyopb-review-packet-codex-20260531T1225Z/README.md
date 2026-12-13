# KYOPB External Lattice-Crypto Review Packet

Packet id: `kyopb-review-packet-codex-20260531T1225Z`

Bead: `flywheel_connectors-kyopb.1.3.1.1.6.3`

Reviewed proof revision: `20409b6efac8ec681d5f8482c26790ffa136dd51`

Packaging revision: `e56318ef842082dc87994f73edbeb5fe8115dfc3`

This packet is prepared for external lattice-cryptography review of the V4
lattice delegation chain. It is not itself an external review result.

## Reading Order

1. `manifest.json` for packet identity, source hashes, and file hashes.
2. `design/source_materials.md` for the design and implementation anchors.
3. `parameters/rationale.md` for parameter and representation rationale.
4. `invariants/public_material.md` for public matrix and verifier invariants.
5. `binding_rationale.md` for request, principal, certificate, and trust-set binding.
6. `proofs/lean_proof_outputs.txt` for theorem and assumption identifiers.
7. `proofs/proof_gauntlet.jsonl` for the fixed-revision proof-gauntlet result.
8. `proofs/evidence/*.jsonl` and `replay_denial_evidence.jsonl` for scenario evidence.
9. `side_channel_redaction.md` for packet redaction and side-channel notes.
10. `known_limitations.md` before forming findings.

## Review State

The proof gauntlet passed at the reviewed revision and the copied JSONL evidence
is from the clean-origin May 31, 2026 gauntlet run
`codex-full-gauntlet-origin-20260531T0403Z`. No external reviewer has examined
this packet yet. Findings and reviewer attestation must be recorded in Beads
before `flywheel_connectors-kyopb.1.3.1.1.6.3` can close.
