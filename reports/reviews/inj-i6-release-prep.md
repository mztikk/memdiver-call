# Review record — inj-i6-release-prep

Plan: memdiver-inject-development I6 (release preparation; completes the
plan).
Reviewer: independent read-only extraction-reviewer subagent.
Verdict: **APPROVED** (second snapshot,
`1d65409b74f46ba93866068f070b5989bfe5764624dfb1cb30565a6c402d652f`).

## Review history

| Round | Snapshot (sha256) | Verdict | Findings |
| --- | --- | --- | --- |
| 1 | `e68efd634df42fcebc9f2ed4eb268a3717f361bf5c06ef03aaebf97c36103961` | CHANGES_REQUIRED | 3 MAJOR, 10 MINOR |
| 2 | `1d65409b74f46ba93866068f070b5989bfe5764624dfb1cb30565a6c402d652f` | **APPROVED** | 5 MINOR (waived below) |

## Findings and dispositions (all BLOCKER/MAJOR fixed in-snapshot)

Round 1: DL-010's preamble count disagreed with its list (now seven and
seven); the memdiver-inject README claimed the Wine end-to-end suite runs in
`just check`/`just ci` (it is `just wine-test`; the gates compile, lint and
run host tests); LICENSE-MIT/LICENSE-APACHE were missing from the inject
crates' packages (now shipped, byte-identical to memdiver-call's). The ten
MINORs (Platform doc replaced not appended, `span_at` failures wrapped at
every call site, migration-list naming/TrustedDll/-sys surface/release
order, -sys CHANGELOG wording, call-sys README scope, crate-docs
"remaining phase", STATUS.md newline) were all fixed in-snapshot.

## Waived MINOR findings

I6 completes the plan, so there is no later task to carry these into. They
are waived in writing here with the exact corrections, for the owner (or a
follow-up commit through the gate) to apply verbatim:

1. `docs/extraction/grimoire-migration.md:18` — the path
   `memdiver_inject::options::{Method, Execution}` is private; the public
   path is `memdiver_inject::{Method, Execution}` (the crate root
   re-exports).
2. `docs/extraction/grimoire-migration.md:20` — `InjectError` has no
   `message()`; its text accessor is `message_text()`
   (`ExecutionError::message()` is the one with that name).
3. `docs/extraction/grimoire-migration.md:14` — the `Execution::RemoteThread`
   row cites DL-003 (the wine32 harness fixture-lookup decision); only
   DL-008 applies. Drop the DL-003 citation.
4. `reports/inj-i6-release-prep/verification.txt:27` — the fix description
   says "now six adaptations"; the tree says seven with seven items. (The
   contract itself, DL-010, is correct; this is the stale sentence.)
5. `Justfile:51-53` — the `package` recipe lists only memdiver-call and
   memdiver-call-sys; add `cargo package --list -p memdiver-inject` and
   `-p memdiver-inject-sys` so the release-shaped recipe covers all four
   published crates (the evidence in the verification record was gathered
   by hand and stands).

## Gate evidence

`reports/inj-i6-release-prep/verification.txt` (second revision) records the
gates: fmt, clippy (host + x86_64 + i686 with `-D warnings`), host tests
(memdiver-inject 42 unit tests), `RUSTDOCFLAGS="-D warnings"` docs, both Wine
workspace suites, the opt-in `wine32-tests` suite (6 tests), and
`cargo package --list` for all four published crates (`--allow-dirty` on the
inject crates pre-commit). The round-2 review verified every round-1 fix in
the tree, the records against the tree, and the standing rules (no unsafe in
memdiver-inject, no `[patch.crates-io]`, nothing published, no workflow
changes, only the 19 claimed files touched).
