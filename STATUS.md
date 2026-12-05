# Extraction status

- Previous pushed commit: `126ba25`
  (`call: fail fast on an undispatched exception during a held call`).
- Previous review task: `call-wine-undispatched-exception`.
- Current task: `call-wine-exc-repro-tests` — memdiver-call regression tests for
  the `126ba25` fix, outside the I0–I6 phases: a deterministic native-Linux wedge
  test (`remote_call::a_held_fault_loop_fails_as_undispatched_exception`, a
  non-resolving `SIGSEGV` handler plus `fixture_wedge`) and an opt-in, faithful
  32-bit Wine-under-hookrys reproduction (new feature-gated fixture
  `memdiver-call-wine-exc-fixture`; `hookrys`/`windows-sys` are optional,
  Windows-target-only dev-dependencies behind `wine32-tests`, so the host and
  default Windows gates stay lean). Building it established the crash is
  32-bit-Wine-specific and that `hookrys`'s default `Redirect` is enough to
  trigger it; recorded in `docs/wine-undispatched-exception.md`.
- Completed phases: I0 (`inj-i0-setup`), I0b (`inj-i0b-memdiver-04`),
  I1 (`inj-i1-design`), I2 (`inj-i2-mapping-core`),
  I3 (`inj-i3-windows-mechanism`), I4 (`inj-i4-tests`),
  I5 (`inj-i5-linux-native-wine`), I6 (`inj-i6-release-prep`).
- Next phase: none — I6 completes the plan; the owner publishes per DL-002.
- Active constraints: `~/repos/grimoire` and `~/repos/memdiver` are read-only
  fixtures; every commit requires a blocking extraction review
  (`extraction-review-gate`) with a budget of at most 5 reviews per commit
  (DL-011; the reviewer is told `Review N of 5`), no written-evidence layer and a
  reviewer that reports only concrete defects (DL-012); nothing is published — the owner publishes in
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
