# Binding Rationale

The V4 lattice delegation path binds authorization to the request context before
or during verification. The reviewed binding dimensions are:

- zone
- period
- operation
- principal
- certificate
- trust set
- request descriptor
- parameter profile
- public material

The policy evidence exercises the structural correspondence between the Lean
model and Rust behavior. The host dispatcher evidence exercises the production
pipeline path, including allow, forged-token denial, mismatched-zone denial,
mismatched-period denial, mismatched-operation denial, mismatched-principal
denial, malformed-preimage denial, missing-certificate denial,
incomplete-chain denial, chain-too-deep denial, and trust-set replay denial.

Replay denial is achieved by including request and trust-set material in the
request descriptor binding. A token replayed against a different trust set or
request descriptor fails closed with a stable lattice error mapping rather than
reusing a previous receipt or authorization decision.

Primary evidence:

- `evidence/lattice-delegation-policy-correspondence-evidence.jsonl`
- `evidence/lattice-policy-dispatcher-evidence.jsonl`
- `replay_denial_evidence.jsonl`

Primary implementation surfaces:

- `crates/fcp-policy/src/lattice_delegation.rs`
- `crates/fcp-policy/tests/lattice_delegation_proptest.rs`
- `crates/fcp-host/tests/lattice_policy_dispatcher_e2e.rs`

