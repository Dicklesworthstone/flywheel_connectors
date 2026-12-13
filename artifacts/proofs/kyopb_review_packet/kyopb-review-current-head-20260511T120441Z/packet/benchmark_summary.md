# Benchmark Summary

The current throughput document is included at `docs/throughput_benchmark.md`.

Key current-state points for review:

- The V4 route is real `TrapGen -> Delegate -> SamplePre -> Verify`, not a stub
  bridge.
- `.12` removed avoidable dense-row work from V4 public-matrix tail
  materialization.
- `.13` optimized selected V4 `A_bar` row reads and sparse verifier products.
- `.14` separated production dispatcher timing from standalone verifier
  comparison timing.
- `.15` introduced bounded public selected-`A_bar` material reuse and brought
  the warmed release verifier path under 1 ms in the documented benchmark.
- The host debug pipeline evidence keeps cold materialization visible while
  showing warmed production checks under the dispatcher target in the included
  throughput document.

Review should treat these benchmark records as implementation evidence and
operator-risk context, not as a cryptographic proof.

