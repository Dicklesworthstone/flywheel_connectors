# Public Material And Verifier Invariants

Public matrix material is represented by seed-backed public identifiers and
profile metadata. The packet evidence avoids expanded matrix dumps and private
basis content.

## Public Material Invariants

- Public matrix reconstruction is deterministic for a given profile and public
  seed context.
- Public matrix cache keys include the profile and public context needed to
  avoid cross-profile reuse.
- Public matrix reconstruction evidence records shape, fixture id hash, result,
  and artifact hash.
- Public matrix evidence does not include expanded matrix rows or private basis
  state.

## Verifier Invariants

- Verifiers reconstruct public material from public metadata only.
- Request binding covers period, operation, principal, certificate, trust set,
  and request descriptor hashes.
- Denial paths are stable and typed through the host dispatcher evidence.
- Serial and parallel verifier paths are expected to agree on result.
- Unsupported or mismatched profiles fail closed.

Primary evidence:

- `proofs/evidence/public-matrix-reconstruction-evidence.jsonl`
- `proofs/evidence/representation-profile-evidence.jsonl`
- `proofs/evidence/trapgen-delegate-route-evidence.jsonl`
- `proofs/evidence/sample-pre-verify-evidence.jsonl`
