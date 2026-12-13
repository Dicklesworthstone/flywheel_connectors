# Parameter and Representation Rationale

The reviewed route supports two explicit profiles:

- `SMALL_TEST`: deterministic small-profile coverage for fast edge-case and
  negative-path testing.
- `V4_REFERENCE`: the reviewed V4 shape used for the post-quantum lattice
  delegation route.

The V4 representation is versioned as representation version 2 and uses
seed-backed public material plus bounded encoded preimages. The packet evidence
records matrix dimensions, coefficient widths, allocation estimates, encoded
lengths, route revision, profile id, and fixture hashes without dumping
secret-bearing material.

Key constraints reviewed by the evidence:

- Public matrix expansion is bounded by the documented allocation ceiling.
- Preimage encoded length is profile-dependent and legacy fixed-size preimages
  are rejected.
- Custom or unsupported profiles fail closed in the route evidence.
- Public-material reconstruction is deterministic from public seed and route
  metadata.
- Operation and principal identifiers domain-separate the right-hand side.

Primary evidence:

- `evidence/representation-profile-evidence.jsonl`
- `evidence/trapgen-delegate-route-evidence.jsonl`
- `evidence/public-matrix-reconstruction-evidence.jsonl`
- `evidence/sample-pre-verify-evidence.jsonl`

Primary implementation surfaces:

- `crates/fcp-crypto-pq/src/lib.rs`
- `crates/fcp-crypto-pq/tests/representation_profile.rs`
- `crates/fcp-crypto-pq/benches/lattice_vs_ed25519_vs_mldsa.rs`

