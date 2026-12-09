# Extraction status

- Previous pushed commit: `0c1a0bf`
  (`call: add structs by value and variadic functions for 0.5.2`).
- Previous review task: `call-structs-variadic`.
- Current task: `call-release-0-6-0` (DL-017) moves the workspace to the published `memdiver` 0.6.0, `memdiver-image` 0.6.0, `windows-sys` 0.101.0, and `hookrys` 0.3.0, folds the unpublished 0.5.2 structs-by-value and variadic release into 0.6.0, and releases all four crates (`memdiver-call-sys`, `memdiver-call`, `memdiver-inject-sys`, `memdiver-inject`) as 0.6.0 with MSRV 1.92 unchanged. Publishing follows the approved, pushed commit under the owner authorization in DL-017 item 5. Owner follow-up (DL-013 item 6) is still open: the CI MSRV job pins Rust 1.85 and needs 1.92.
- Completed phases: I0 (`inj-i0-setup`), I0b (`inj-i0b-memdiver-04`),
  I1 (`inj-i1-design`), I2 (`inj-i2-mapping-core`),
  I3 (`inj-i3-windows-mechanism`), I4 (`inj-i4-tests`),
  I5 (`inj-i5-linux-native-wine`), I6 (`inj-i6-release-prep`).
- Next phase: none — I6 completes the plan; the owner publishes per DL-002.
- Active constraints: `~/repos/grimoire` and `~/repos/memdiver` are read-only
  fixtures; every commit requires a blocking extraction review
  (`extraction-review-gate`) with a budget of at most 5 reviews per commit
  (DL-011; the reviewer is told `Review N of 5`), no written-evidence layer and a
  reviewer that reports only concrete defects (DL-012); nothing is published by agents except the 0.5.0 cascade the owner authorized in DL-013 item 5, the 0.5.1 call crates in DL-014 item 7, and the 0.6.0 cascade in DL-017 item 5 (0.5.2 was never published and ships inside 0.6.0) — the owner publishes in
  the order memdiver 0.4 (done) -> memdiver-call 0.4 -> memdiver-inject 0.4
  (see `docs/extraction/DECISION_LOG.md` DL-002); injection tests only
  against fixture processes started by the tests. DL-003: closed by DL-014
  item 6 (the wine32 suite finds its fixture without an override). DL-004: HijackThread is i686-only. DL-007: x64 module bases come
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
