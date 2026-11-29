# Extraction status

- Previous pushed commit: `8245f54` (`inject: design memdiver-inject and the
  Grimoire parity list`).
- Previous review task: `inj-i1-design` (APPROVED, fourth snapshot; all
  findings from four review rounds fixed).
- Current phase: I2 (`inj-i2-mapping-core`) — the pure mapping core in the
  safe crate with the ported manual_map tests and the PE32+ decision.
- Completed phases: I0 (`inj-i0-setup`), I0b (`inj-i0b-memdiver-04`),
  I1 (`inj-i1-design`).
- Active constraints: `~/repos/grimoire` and `~/repos/memdiver` are read-only
  fixtures; every commit requires a blocking extraction review
  (`extraction-review-gate`); nothing is published — the owner publishes in the
  order memdiver 0.4 (done) -> memdiver-call 0.4 -> memdiver-inject 0.4
  (see `docs/extraction/DECISION_LOG.md` DL-002); injection tests only against
  fixture processes started by the tests. DL-003: the wine32 suite is run with
  `MEMDIVER_CALL_WINE32_FIXTURE` until its harness lookup is fixed. Library
  gaps: `docs/extraction/LIBRARY_GAPS.md` (GAPS-001 instruction-cache flush,
  GAPS-002 wine32 safe-point selection, GAPS-003 preferred-base allocation,
  GAPS-004 file identity).
