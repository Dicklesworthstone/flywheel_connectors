# Side-Channel and Redaction Notes

The packet is intended for external review without exposing secret-bearing
material. Evidence artifacts use hashes, dimensions, timing buckets, and stable
scenario ids rather than raw sensitive values.

Excluded from packet artifacts:

- trapdoor coefficients
- preimage coefficients
- secret seeds
- expanded secret matrices
- raw operation text
- raw principal text
- raw zone labels
- tokens or auth-header strings
- provider bodies
- private reviewer contact data
- local private paths
- PII

The proof bundle redaction scan checked the gauntlet and evidence JSONL set for
the forbidden strings above and recorded `redaction_scan_postretry` as `pass` in
`proofs/postretry-summary.jsonl`.

Timing evidence is included for review because performance behavior is part of
the V4 route risk surface. These timing records are not constant-time claims;
they are operator and benchmark evidence for the current implementation.

