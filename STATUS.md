# Extraction status

- Previous pushed commit: `7a2814a` (`inject: set up memdiver-inject workspace
  members and extraction tooling`).
- Previous review task: `inj-i0-setup` (APPROVED, two snapshots; two MINOR
  waivers carried into this commit's diff and named in its record).
- Current phase: I0b (`inj-i0b-memdiver-04`) — move `memdiver-call` and
  `memdiver-call-sys` to published memdiver 0.4.0, bump to 0.4.0, keep every
  test passing.
- Completed phases: I0 (`inj-i0-setup`).
- Active constraints: `~/repos/grimoire` and `~/repos/memdiver` are read-only
  fixtures; every commit requires a blocking extraction review
  (`extraction-review-gate`); nothing is published — the owner publishes in the
  order memdiver 0.4 (done) → memdiver-call 0.4 → memdiver-inject 0.4
  (see `docs/extraction/DECISION_LOG.md` DL-002); injection tests only against
  fixture processes started by the tests. DL-003: the wine32 suite is run with
  `MEMDIVER_CALL_WINE32_FIXTURE` until its harness lookup is fixed.
