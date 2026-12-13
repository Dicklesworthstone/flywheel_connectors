# Known Limitations

This packet does not close the external-review bead by itself.

## Review Process Limitations

- No qualified external reviewer has examined the packet yet.
- No reviewer identity, channel, or engagement timeline is recorded in this
  packet.
- No finding disposition artifact exists yet because no external findings have
  been received.

## Technical Limitations

- The proof claim is fixed to revision
  `20409b6efac8ec681d5f8482c26790ffa136dd51`.
- Later unrelated commits on `main` are not covered by the proof-gauntlet run.
- The packet covers the current V4 reference implementation and denial
  scenarios; it is not a claim that all future production profiles are reviewed.
- The packet does not include a live external cryptographer sign-off.
- The packet does not include a separate side-channel audit beyond the evidence
  and design notes listed here.

## Closure Requirements Still Open

Before `flywheel_connectors-kyopb.1.3.1.1.6.3` can close:

- a qualified external reviewer or approved public review channel must examine
  the packet
- review date, packet hash, reviewed artifact hashes, finding ids, severity,
  recommendations, and dispositions must be recorded
- every material finding must be closed or tracked by a follow-up bead
- `scripts/close_kyopb_external_review.sh` must pass
