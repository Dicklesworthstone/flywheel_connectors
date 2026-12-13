# Parameter And Representation Rationale

The reviewed V4 lattice delegation chain uses two profiles:

- `SMALL_TEST` for cheap deterministic shape, serialization, and denial tests.
- `V4_REFERENCE` for the proof-gauntlet chain and host dispatcher scenarios.

The design pins a seed-backed public matrix representation and keeps private
basis-bearing state behind redacted, non-serializing envelopes. Public material
is reconstructed from public seeds and hashed identifiers; evidence records use
hashes, profile ids, relation summaries, length buckets, and pass/fail fields
instead of private numeric material.

The route packet chooses an internal Rust MP12/CHKP path and rejects direct
production dependence on prototype FFI math crates. The implementation evidence
therefore focuses on:

- parameter/profile mismatch rejection
- malformed public material header rejection
- malformed tail-vector length rejection
- period mismatch and outside-period rejection
- norm-bound failure
- unsupported profile rejection
- serial versus parallel verifier equivalence
- public matrix cache-key boundaries

Benchmark coverage is recorded in `proofs/proof_gauntlet.jsonl` under:

- `trap_gen`
- `delegate`
- `sample_pre`
- `verify`
- `full_crypto_route`
- `host_dispatcher_pipeline`

This packet does not assert that the reviewed arithmetic is a final production
cryptographic standard. It asserts that the current V4 reference route, proof
correspondence, denial behavior, and redaction-safe evidence are ready for
external cryptographic review.
