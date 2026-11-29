# Extraction status

- Previous pushed commit: `7419bf9` (`call: move to memdiver 0.4 and release
  0.4.0`).
- Previous review task: `inj-i0b-memdiver-04` (APPROVED; its two carried
  MINOR fixes — memdiver-call-sys CHANGELOG wording and the wine32
  `--test-threads=1` documentation — land in this commit's diff and are named
  in its record).
- Current phase: I1 (`inj-i1-design`) — design document with the public API
  sketch, threat/failure analysis, Wine specifics and the I5 stretch go/no-go,
  plus the full Grimoire parity list.
- Completed phases: I0 (`inj-i0-setup`), I0b (`inj-i0b-memdiver-04`).
- Active constraints: `~/repos/grimoire` and `~/repos/memdiver` are read-only
  fixtures; every commit requires a blocking extraction review
  (`extraction-review-gate`); nothing is published — the owner publishes in the
  order memdiver 0.4 (done) → memdiver-call 0.4 → memdiver-inject 0.4
  (see `docs/extraction/DECISION_LOG.md` DL-002); injection tests only against
  fixture processes started by the tests. DL-003: the wine32 suite is run with
  `MEMDIVER_CALL_WINE32_FIXTURE` until its harness lookup is fixed. Library
  gaps: `docs/extraction/LIBRARY_GAPS.md` (GAPS-001 instruction-cache flush,
  GAPS-002 wine32 safe-point selection, GAPS-003 preferred-base allocation,
  GAPS-004 file identity).
