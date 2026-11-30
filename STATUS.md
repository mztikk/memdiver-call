# Extraction status

- Previous pushed commit: `0b9b82e` (`inject: add the pure manual-map core
  with ported tests`).
- Previous review task: `inj-i2-mapping-core` (APPROVED, fourth snapshot; all
  MAJOR findings fixed across four review rounds, remaining MINORs waived in
  the review record).
- Current phase: I3 (`inj-i3-windows-mechanism`) — the Windows mechanism:
  LoadLibrary and ManualMap injection with RemoteThread and i686 HijackThread
  execution, the import resolver, and the Grimoire stage-code parity.
- Completed phases: I0 (`inj-i0-setup`), I0b (`inj-i0b-memdiver-04`),
  I1 (`inj-i1-design`), I2 (`inj-i2-mapping-core`).
- Next phase: I4 (`inj-i4-tests`) — end-to-end Wine tests on i686 and x86_64
  against fixture processes started by the tests.
- Active constraints: `~/repos/grimoire` and `~/repos/memdiver` are read-only
  fixtures; every commit requires a blocking extraction review
  (`extraction-review-gate`); nothing is published — the owner publishes in the
  order memdiver 0.4 (done) -> memdiver-call 0.4 -> memdiver-inject 0.4
  (see `docs/extraction/DECISION_LOG.md` DL-002); injection tests only against
  fixture processes started by the tests. DL-003: the wine32 suite is run with
  `MEMDIVER_CALL_WINE32_FIXTURE` until its harness lookup is fixed. DL-004:
  HijackThread is i686-only. DL-007: x64 module bases come from the verified
  module lookup; manual map rejects image/target bitness mismatches.
  Library gaps: `docs/extraction/LIBRARY_GAPS.md` (GAPS-001 instruction-cache
  flush, GAPS-002 wine32 safe-point selection, GAPS-003 preferred-base
  allocation, GAPS-004 file identity, GAPS-005 PAGE_WRITECOPY protection,
  GAPS-006 region allocation base).
