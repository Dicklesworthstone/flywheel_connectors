# Source Materials

This packet uses repo-relative source paths and SHA-256 hashes so reviewers can
reconstruct the exact design and implementation context without embedding
private machine paths.

## Design And Route Inputs

| Path | SHA-256 | Role |
| --- | --- | --- |
| `docs/post-quantum/lattice_trapdoor_delegation.md` | `bcc3646a0c70d9cfa51004a12b274bf9cc42308c9b12ff268ba7f29e5cc0ceb3` | Design rationale for lattice delegation, representation, and verifier model. |
| `docs/post-quantum/lattice_primitive_route_packet_2026-05-08.md` | `e95b4aeae45adfcb3a82232deeace0ec80812a7a9735b14c92ac91981f10510e` | Route decision packet for the internal MP12/CHKP implementation path. |
| `docs/post-quantum/evidence/lattice_primitive_route_packet_2026-05-08.jsonl` | `ee6ab78962af9bc0ca1693d34537a05d47e832459ee74ddd93c14ec06b7b8bc2` | Route decision evidence record. |
| `docs/post-quantum/throughput_benchmark.md` | captured by manifest | Current throughput benchmark narrative; not copied raw because it contains local benchmark command examples. |

## Proof And Harness Inputs

| Path | SHA-256 | Role |
| --- | --- | --- |
| `scripts/e2e/lattice_delegation_assurance_gauntlet.sh` | `58f304ddf513339173245616f9be03f20165bf803df474f833095f391a5ea7ad` | Repeatable proof gauntlet. |
| `scripts/e2e/lattice_delegation_formal_correspondence.sh` | `6006bc61dca1f23ac26495493c5fb4cf459a58d420376d486904ea3ec53c99fb` | Formal correspondence harness. |
| `lean/Fcp/Invariants/LatticeDelegation.lean` | `003c87900b1e93998e8f4d9b9af4092447002a1ceb069f99d1927d877051c7ee` | Lean theorem source. |

## Implementation And Test Inputs

| Path | SHA-256 | Role |
| --- | --- | --- |
| `crates/fcp-crypto-pq/tests/representation_profile.rs` | captured by manifest | Representation profile tests and evidence helpers. |
| `crates/fcp-policy/src/lattice_delegation.rs` | captured by manifest | Policy lattice delegation implementation surface. |
| `crates/fcp-policy/tests/lattice_delegation_proptest.rs` | `51609e0568801a2e849ac822e05d6f361a0ec79b366fbd3eb78c4dfae653db5e` | Policy property and correspondence tests. |
| `crates/fcp-host/tests/lattice_policy_dispatcher_e2e.rs` | `342caede1313689e6a8ec296f68cb5efab80287692bd0a8b38e6b01d813a8beb` | Production host dispatcher allow and denial E2E. |
| `crates/fcp-crypto-pq/benches/lattice_vs_ed25519_vs_mldsa.rs` | `e2ae3612ec2a2875e503fb9ef0bde4e796027154c8e5f5cf2882464cf8a017d1` | Benchmark groups for setup, delegation, sampling, verify, route, and host pipeline. |

## Fixed-Revision Scope

The proof bundle proves the reviewed revision
`20409b6efac8ec681d5f8482c26790ffa136dd51`. Later unrelated commits may exist
on `main`; they are outside this packet unless explicitly re-proven.
