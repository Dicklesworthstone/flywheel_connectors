# Binding Rationale

The reviewed dispatcher path binds lattice delegation evidence to the operation
being authorized rather than treating a valid mathematical witness as a generic
credential.

## Binding Fields

Evidence and verifier logic bind these public or hashed fields:

- zone and period identity hashes
- certificate identity hash
- trust-set identity hash
- operation identity hash
- principal identity hash
- request descriptor hash
- profile id
- theorem and assumption ids

## Denial Scenarios

The proof gauntlet covers these host dispatcher scenarios:

- `allow_v4_reference`
- `deny_forged_v4_reference`
- `deny_trust_set_replay_v4_reference`
- `deny_mismatched_operation`
- `deny_mismatched_principal`

`replay_denial_evidence.jsonl` is a packet-level copy of the host dispatcher
evidence so reviewers can inspect trust-set replay and request-binding denial
without chasing an external artifact path.

## Review Focus

External reviewers should check whether the public context included in the
binding fields is sufficient to prevent substitution across zones, periods,
operations, principals, certificates, trust sets, and request descriptors.
