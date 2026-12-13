# Implementation File List

The fixed proof revision is:

`20409b6efac8ec681d5f8482c26790ffa136dd51`

Primary implementation, test, proof, and benchmark files:

- `lean/Fcp/Invariants/LatticeDelegation.lean`
- `crates/fcp-crypto-pq/src/lib.rs`
- `crates/fcp-crypto-pq/tests/representation_profile.rs`
- `crates/fcp-crypto-pq/benches/lattice_vs_ed25519_vs_mldsa.rs`
- `crates/fcp-policy/src/lattice_delegation.rs`
- `crates/fcp-policy/tests/lattice_delegation_proptest.rs`
- `crates/fcp-host/tests/lattice_policy_dispatcher_e2e.rs`
- `scripts/e2e/lattice_delegation_formal_correspondence.sh`
- `scripts/e2e/lattice_delegation_assurance_gauntlet.sh`
- `docs/post-quantum/lattice_trapdoor_delegation.md`
- `docs/post-quantum/lattice_primitive_route_packet_2026-05-08.md`
- `docs/post-quantum/evidence/lattice_primitive_route_packet_2026-05-08.jsonl`
- `docs/post-quantum/throughput_benchmark.md`

The packet manifest records SHA-256 hashes for packet-local files. The
`design/source_materials.md` file records source hashes for the key upstream
documents and proof harnesses.
