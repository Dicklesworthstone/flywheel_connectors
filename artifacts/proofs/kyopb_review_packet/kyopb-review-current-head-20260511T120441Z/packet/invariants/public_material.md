# Public Material and Cache Invariants

The verifier operates on public material only. The selected `A_bar` cache is
bounded and keyed by public route inputs:

- primitive route id
- route revision
- parameter hash
- public seed
- selected-column hash
- selected-column count

The cache does not store verification decisions, receipts, preimages, operation
hashes, principals, zones, periods, certificates, trust sets, request
bindings, trapdoor material, or secret seeds. The public tail block is decoded
and multiplied during verification, so malformed public tail material remains
observable as a denial instead of being hidden by a cache hit.

The evidence covers:

- deterministic public-material reconstruction for `SMALL_TEST` and
  `V4_REFERENCE`
- malformed public-tail length denial
- public binding hash mismatch denial
- public seed mismatch denial
- route revision mismatch denial
- unsupported profile denial
- deterministic serial-vs-parallel verifier behavior through the same route
  evidence and host dispatcher evidence

Primary evidence:

- `evidence/public-matrix-reconstruction-evidence.jsonl`
- `evidence/sample-pre-verify-evidence.jsonl`
- `evidence/lattice-policy-dispatcher-evidence.jsonl`
- `docs/throughput_benchmark.md`

