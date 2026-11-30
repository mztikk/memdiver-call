# Extraction status

- Previous pushed commit: `f56202e` (`inject: add fixture DLLs and
  end-to-end Wine injection tests`).
- Previous review task: `inj-i4-tests` (APPROVED, third snapshot; two
  CHANGES_REQUIRED rounds fixed, three MINOR findings waived in the review
  record and fixed with `inj-i5-linux-native-wine`).
- Current phase: I5 (`inj-i5-linux-native-wine`, stretch) — the native
  Linux -> 32-bit Windows PE under Wine path (`memdiver_inject::wine`):
  LoadLibrary and ManualMap through `memdiver-call`'s wine32 mechanism at a
  caller-supplied safe point, imports by remote export resolution, with the
  opt-in `wine32-tests` end-to-end suite.
- Completed phases: I0 (`inj-i0-setup`), I0b (`inj-i0b-memdiver-04`),
  I1 (`inj-i1-design`), I2 (`inj-i2-mapping-core`),
  I3 (`inj-i3-windows-mechanism`), I4 (`inj-i4-tests`).
- Next phase: I6 (`inj-i6-release-prep`).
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
  boundaries. DL-009: the allocation-failure leg is substituted (dead
  target establishment failure + I3 guard tests). DL-010: the I5 mechanism
  adaptations (EDX:EAX narrowing, no-handle VirtualAlloc/VirtualProtect,
  header-derived module spans, dependency-load flow shape).
  Library gaps: `docs/extraction/LIBRARY_GAPS.md` (GAPS-001 instruction-cache
  flush, GAPS-002 wine32 safe-point selection, GAPS-003 preferred-base
  allocation, GAPS-004 file identity, GAPS-005 PAGE_WRITECOPY protection,
  GAPS-006 region allocation base, GAPS-007 memdiver module enumeration
  misses Wine 32-bit PE modules).
