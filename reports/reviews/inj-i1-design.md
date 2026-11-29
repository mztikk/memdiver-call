# Review: inj-i1-design

Plan sections / phase ids: memdiver-inject-development I1 (design document:
public API sketch, Grimoire parity list, threat/failure analysis, Wine
specifics, I5 stretch go/no-go).

Diff: reports/reviews/inj-i1-design.diff
Diff SHA-256: f4f91a588692c91f152fb7e7dbd048168e8a7ac7e4bbc3354d77ea508c4314f8

Attestation: the committed diff equals the reviewed snapshot; only this record
and the snapshot were added after approval.

Reviewer: extraction-reviewer (read-only subagent, no shell, did not write the
code).

Verdict: APPROVED

Review history: four snapshots.
- Round 1 (sha 5ed4716f...): CHANGES_REQUIRED — 3 MAJOR, 5 MINOR.
- Round 2 (sha 1b048e5e...): CHANGES_REQUIRED — 3 MAJOR (two residuals of
  round-1 MAJORs, one new), 5 MINOR.
- Round 3 (sha b4166c4b...): APPROVED with 4 MINOR.
- Round 4 (sha f4f91a58..., the reviewed snapshot above): APPROVED, no
  findings; all four round-3 MINORs verified fixed against the source
  fixtures.

Findings (all disposition: fixed, each in the snapshot named above):
Round 1:
- MAJOR design §3/§4 + parity §2/§4.5/§4.6 - 32-bit address arithmetic baked
  into a design requiring x86_64 (u32 module base, 0x%08x formatting, u32
  verify_procedure truncation; x64 LoadLibrary GetExitCodeThread DWORD
  truncation unaddressed) - fixed: module is Option<u64> with 0x%08x (PE32)
  / 0x%016x (PE32+) formatting, full-width comparisons on x64, x64 LoadLibrary
  base via memdiver module lookup with a complete failure matrix.
- MAJOR parity §4.5 + threat table - 'same two-attempt behaviour' claimed for
  memdiver allocation - fixed: GAPS-003 recorded, behaviour restated as
  allocate-any + dropped preferred-base attempt (see round-2 MAJOR for the
  corrected consequence).
- MAJOR parity §5 - code-surface list incomplete and self-contradictory -
  fixed: list completed (path_too_long, module_snapshot_first,
  process_snapshot_first, later open_process) and a memdiver->InjectError
  translation rule added.
- MINORs - launcher test count 15; four unnamed failure messages named
  (relocation block overflow, string RVA overflow, could not read an import
  module path, remote import base disappeared); file-identity gap recorded as
  GAPS-004; success message construction listed as staying with Grimoire's
  report shim; I4 matrix qualified per new DL-004 - all fixed.
Round 2:
- MAJOR design §5 'What is retried' - stale preferred-base fallback claim -
  fixed (removed; BAD_LENGTH qualified as memdiver's detail).
- MAJOR parity §4.5 + GAPS-003 + threat table - mischaracterised consequence
  of dropping the preferred-base attempt - fixed: relocation-less images were
  never loadable in the source (base-0 validation pass); only the delta-0 fast
  path is lost; fail-closed class is relocation overflow at the chosen delta.
- MAJOR design §7 - I5 feasibility cited call_export on the wine32 path where
  memdiver-call returns Unsupported - fixed: target-side PE export resolution
  (memdiver-image + remote base, forwarders followed) is the named mechanism
  and the import-resolution adaptation is in the I5 scope.
- MINORs - open_process code disposition + Injector::open mapping; stale gap
  counts in design §2/STATUS.md; remote_load_library row scoped to PE32/i386;
  nonzero-DWORD/failed-lookup outcome; AlreadyLoaded wire rendering (module
  Option, shim message) - all fixed.
Round 3:
- MINOR parity §6 - inject/inject_with and command_spec rows missing - fixed
  (rows added; all named error strings cross-checked against inject.rs).
- MINOR parity §6 - nonexistent symbol 'ExecutionContext' - fixed (renamed
  InjectionMethod / ExecutionMethod with the LoaderError-vs-String note).
- MINOR verification.txt - stale GAPS list in the change description - fixed.
- MINOR design §3 - x64 matrix lacked the zero-DWORD + successful-lookup cell
  - fixed (Injected with the verified base; lookup authoritative).

Verification: reports/inj-i1-design/verification.txt (just check: 17 + 43
unit, 22 integration, 2 doc, 0 failures; windows-check and windows-clippy for
both Windows targets; wine-test x86_64 and i686: 11 test-result blocks each,
all ok; the opt-in wine32 suite is code-untouched, last run 13/13 in the
inj-i0b record). Not run: MSRV 1.85 (CI job), native msvc targets (CI only).

Ported sources and tests: none (design phase; the parity list is the porting
contract for I2/I3 and maps every source file and test).

No-degradation check: pass. Docs-only plus the two carried fixes owed from the
inj-i0b-memdiver-04 record (memdiver-call-sys/CHANGELOG.md wording;
-- --test-threads=1 in AGENTS.md and both README.md occurrences) — both match
those waivers exactly. No .rs, manifest, workflow or lint changes.

Waivers: none (every finding fixed).
