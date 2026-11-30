# Extraction status

- Previous pushed commit: `535b2e5` (`inject: add the Windows injection
  mechanism with both execution methods`).
- Previous review task: `inj-i3-windows-mechanism` (APPROVED, seventh
  snapshot; six CHANGES_REQUIRED rounds fixed, two MINOR findings waived in
  the review record for `inj-i4-tests`).
- Current phase: I4 (`inj-i4-tests`) — fixture DLLs and host process, and
  end-to-end Wine tests on i686 and x86_64 covering LoadLibrary and
  ManualMap with both execution methods, failure injection with leak
  checks, and double-injection detection.
- Completed phases: I0 (`inj-i0-setup`), I0b (`inj-i0b-memdiver-04`),
  I1 (`inj-i1-design`), I2 (`inj-i2-mapping-core`),
  I3 (`inj-i3-windows-mechanism`).
- Next phase: I5 (`inj-i5-linux-native-wine`, stretch; the I1 design says
  "Go, with a narrow scope and hard stop conditions"), then I6
  (`inj-i6-release-prep`).
- Active constraints: `~/repos/grimoire` and `~/repos/memdiver` are read-only
  fixtures; every commit requires a blocking extraction review
  (`extraction-review-gate`); nothing is published — the owner publishes in
  the order memdiver 0.4 (done) -> memdiver-call 0.4 -> memdiver-inject 0.4
  (see `docs/extraction/DECISION_LOG.md` DL-002); injection tests only
  against fixture processes started by the tests. DL-003: the wine32 suite
  is run with `MEMDIVER_CALL_WINE32_FIXTURE` until its harness lookup is
  fixed. DL-004: HijackThread is i686-only. DL-007: x64 module bases come
  from the verified module lookup; dependency loads keep exit-code
  semantics (api-set names). DL-008: TrustedDll trust marker; machine
  match; entry establishment; native wide paths; identity at execution
  boundaries.
  Library gaps: `docs/extraction/LIBRARY_GAPS.md` (GAPS-001 instruction-cache
  flush, GAPS-002 wine32 safe-point selection, GAPS-003 preferred-base
  allocation, GAPS-004 file identity, GAPS-005 PAGE_WRITECOPY protection,
  GAPS-006 region allocation base).
