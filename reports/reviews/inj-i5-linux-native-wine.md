# Review record — inj-i5-linux-native-wine

Plan: memdiver-inject-development I5 (the stretch phase: native Linux ->
32-bit Windows PE under Wine via `memdiver_inject::wine`).
Reviewer: independent read-only extraction-reviewer subagent.
Verdict: **APPROVED** (third snapshot,
`ae84f257b506c4ec8d07c815eff0306190ba61502dd8f190ac10be4efb3770d0`).

## Review history

| Round | Snapshot (sha256) | Verdict | Findings |
| --- | --- | --- | --- |
| 1 | `cd9f4c1987816fec04270af6ca2267fda7c13900a852505a661362f76464e182` | CHANGES_REQUIRED | 4 MAJOR, 5 MINOR |
| 2 | `1b03251d09861281b843a94cac15a77a2486a179631a874cd8f0c37412766650` | CHANGES_REQUIRED | 3 MAJOR, 8 MINOR |
| 3 | `ae84f257b506c4ec8d07c815eff0306190ba61502dd8f190ac10be4efb3770d0` | **APPROVED** | 8 MINOR (waived below) |

## Findings and dispositions (all BLOCKER/MAJOR fixed in-snapshot)

Round 1: the DllMain-FALSE path freed the image against `InjectError::Entry`'s
keep contract (now the executor phase keeps, pre-execution failures free);
`VirtualProtect`'s BOOL was discarded and stage codes inferred (now checked
with per-call-site codes); write-stage codes were cross-wired and the load
path dropped the read-back verify (now the source's per-flow codes and
verification); the resolver's load cycle recursed without bound when
`kernel32` was unlisted (now a re-entrancy guard fails cleanly).

Round 2: the TLS index was never initialised (now `TlsAlloc` runs like the
source's entry stub, index stored at `AddressOfIndex` before the callbacks);
validation ran after the allocation (now the Windows flow's exact order:
budget, base-0 validation pass, 32-bit gate, then allocate the validated
size); the TLS directory was parsed after the write (now extracted
pre-write, so malformed TLS is a static `manual_tls` rejection). The
mismatch codes, `GetLastError`-carrying `Platform` errors, checked parser
arithmetic, doc refreshes, GAPS-007 scope, DL-010 item 5 and the export
cache round out the fixes.

## Waived MINOR findings (fixed in `inj-i6-release-prep`)

1. `docs/extraction/DECISION_LOG.md:190` — DL-010's preamble says "four"
   adaptations; five are listed. Update the count.
2. `memdiver-inject/src/wine.rs:488-489` — `resolve_export`'s doc still says
   forwarders are followed "through the target's module list"; use the
   GAPS-007/DL-010 span wording.
3. `memdiver-inject/src/wine.rs:48-50` — `PSEUDO_PROCESS`'s doc names
   `VirtualAlloc`/`VirtualProtect` as pseudo-handle users; on this path only
   `FlushInstructionCache` receives it.
4. `memdiver-inject/src/wine.rs:526-527, 551-555` — `module_span`'s
   `find_module`/`span_at` failures surface as `module_snapshot`/`remote_read`
   instead of the caller's stage code (the Windows resolver wraps as
   `manual_import`). Wrap under the caller's code or record the codes in
   `manual_map`'s error list.
5. `memdiver-inject/src/error.rs:61-63` — `InjectError::Platform` is
   documented as local-OS-only though the wine path stores a remote
   `GetLastError` (best-effort: resolving the reader can clobber the code).
   Document the remote-origin semantics.
6. `memdiver-inject/src/wine.rs:242-250` — the load path frees the wide-path
   buffer unconditionally; the Windows path keeps it when the mechanism
   reports `argument_in_use`. Record the deviation or surface the flag.
7. `memdiver-inject/src/wine.rs:562-570` — `span_at` reads a fixed 0x400-byte
   header window; record the bound (legitimate headers beyond it are
   rejected as malformed).
8. `reports/inj-i5-linux-native-wine/verification.txt:26-27, 134-136` — the
   record says the wild-e_lfanew test value is `0xffff_ffff` while the tree
   uses `0xffff_fff0`, and the test inventory omits the two
   `pe_size_of_image` tests. Correct when the file is next touched.

## Gate evidence

`reports/inj-i5-linux-native-wine/verification.txt` (third revision) records
the gates: fmt, clippy (host + x86_64 + i686 with `-D warnings`), host tests
(memdiver-inject 42 unit tests), `RUSTDOCFLAGS="-D warnings"` docs, both Wine
workspace suites, and the opt-in `wine32-tests` suite (6 tests). The round-3
reviewer verified every round-2 fix in the tree, the failure-disposition
split against `flow.rs`, the export-cache locking, and the standing rules
(no unsafe in memdiver-inject, FFI only in -sys, memdiver for remote memory,
self-spawned fixtures only, records match the tree).
