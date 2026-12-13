# Known Limitations

- The repeatable gauntlet script did not complete as a single all-pass process
  in this run. It stopped at `cargo_clippy_host_dispatcher` after an `rch`
  SSH/rsync reset before Cargo ran. The failed record is preserved in
  `proofs/proof_gauntlet.jsonl`; the passing remote retry and postchecks are in
  `proofs/postretry-summary.jsonl`.
- This packet is a request for external review, not a review result.
  `flywheel_connectors-kyopb.1.3.1.1.6.3` must stay open until a qualified
  external reviewer or approved public review channel examines it and material
  findings are disposed or filed as follow-up beads.
- `V4_REFERENCE` is the reviewed V4 route shape. Custom production profiles are
  not accepted by the evidence and must fail closed unless separately reviewed.
- The warmed verifier path is much faster than the cold materialization path.
  Cold materialization remains visible in evidence and should not be hidden in
  operator-facing logs.
- The Lean proof records stable theorem and assumption boundaries. Review should
  examine both the mechanized assumptions and the Rust correspondence evidence.

