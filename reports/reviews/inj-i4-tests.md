# Review record — inj-i4-tests

Plan: memdiver-inject-development I4 (fixtures and end-to-end Wine tests on
i686 and x86_64).
Reviewer: independent read-only extraction-reviewer subagent.
Verdict: **APPROVED** (third snapshot,
`150a42399b291c9132dfc55fca0b399b6d750d2fa44028e02c1069f33e28a66b`).

## Review history

| Round | Snapshot (sha256) | Verdict | Findings |
| --- | --- | --- | --- |
| 1 | `a4b2aaa4bc5c2b8f249950e3de89c4cb9bc43fff51f41d8b63e6e747befd3299` | CHANGES_REQUIRED | 2 MAJOR, 6 MINOR |
| 2 | `b3a4b74eea05a4d8631ff09041ecc09ebffb4c08818d6d86c664f395a206ae5b` | CHANGES_REQUIRED | 1 MAJOR, 3 MINOR |
| 3 | `150a42399b291c9132dfc55fca0b399b6d750d2fa44028e02c1069f33e28a66b` | **APPROVED** | 3 MINOR (waived below) |

## Findings and dispositions (all BLOCKER/MAJOR fixed in-snapshot)

Round 1: the two I3-waived MINORs promised "fixed in inj-i4-tests" were
absent (now fixed here: the `hijack_resume` composite message whitespace and
the two docs files' trailing newlines); the allocation-failure record claim
was overstated (the dead-target test now pins `module_snapshot`, the
substitution is recorded as DL-009); `.wcopy` constant/comment mismatch
(0x8000_0040 as documented); unsupported record claims (relocation
assertions added; double-injection wording corrected); parity section 9
item 6 restated the refined dependency precedence; the "never falsely fail"
claim softened; leak checks upgraded from counts to region sets; the fixture
host comment made honest.

Round 2: the relocation assertion was in only one of two manual-map tests
(now in both, including the i686 hijack path); DL-007's absolute sentence
softened in place; fixture comments updated to the ~4 MiB scale; the
dependency failure arms keep the lookup cause (rejected_with_source).

## Waived MINOR findings (fixed in `inj-i5-linux-native-wine` or
`inj-i6-release-prep`, whichever lands first)

1. `memdiver-inject/src/inject.rs:504-525` — the dependency failure arms
   (`exit_code == 0` with lookup `Err`/`Ok(None)`) have no unit test pinning
   `rejected_with_source`; add cases beside the existing matrix tests.
2. `memdiver-inject-tests/fixtures/fixture_writecopy.c:9` — `big_blob` is
   unreferenced (whether the linker keeps it is toolchain-dependent) and no
   assertion pins `SizeOfImage >= FIXTURE_SCALE`; reference it in `DllMain`
   as `fixture_bad_import.c` does and assert the size in `build.rs`.
3. `reports/inj-i4-tests/verification.txt:123-125` — the cosmetic note
   attributes the unused-dependency warning imprecisely; it is cargo's
   default manifest `unused_dependencies` warning (visible in build output,
   not a clippy lint). Reword when the file is next touched.

## Gate evidence

`reports/inj-i4-tests/verification.txt` (third revision) records the gates:
fmt, clippy (host + x86_64 + i686 with `-D warnings`), host tests,
`RUSTDOCFLAGS="-D warnings"` doc build, and both Wine workspace suites
(memdiver-inject-tests: 7 x64 / 8 i686 end-to-end tests, stable across
repeated runs). The round-3 reviewer verified the test inventory, the leak
instrument's coverage of the artifacts the failing paths allocate, the
fixture purposes, and the layering rules against the tree.
