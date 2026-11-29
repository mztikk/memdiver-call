# Review: inj-i0-setup

Plan sections / phase ids: memdiver-inject-development I0 (setup); STANDARD_RULES
"Start of every task". First commit of extraction work package 3 in this repo.

Diff: reports/reviews/inj-i0-setup.diff
Diff SHA-256: 96b186fe5fdf0391ea69afe94df1adc75a005d77ca394bebc490e64a3d909dbf

Attestation: the committed diff equals the reviewed snapshot; only this record
and the snapshot were added after approval.

Reviewer: extraction-reviewer (read-only subagent, no shell, did not write the
code).

Verdict: APPROVED

Review history: two snapshots. The first (SHA-256
8f7262e6b47630aefbc93e4ebc1c95037f267c416d65a145242f0333eb0e264c) was
APPROVED with four MINOR findings (1-4 below); all four were fixed, the
snapshot was regenerated (replacing the read-only file per the gate) and a
fresh review of the new diff (SHA-256 above) returned APPROVED with two MINOR
findings (5-6 below), waived as recorded.

Findings:
- MINOR reports/inj-i0-setup/verification.txt:30 - i686 Wine run claimed
  0 failures without counts and pointed outside reports/ - disposition: fixed
  (both Wine runs now record per-suite test result counts in verification.txt).
- MINOR reports/inj-i0-setup/verification.txt:19-34 - cargo package --list
  outputs from the quality gate were not recorded - disposition: fixed
  (recorded: 12 files for memdiver-call, 18 for memdiver-call-sys, run with
  --allow-dirty because the tree is uncommitted at verification time).
- MINOR docs/extraction/DECISION_LOG.md:26-41 - DL-002 asserts memdiver
  0.4.0 is published on crates.io; unverifiable offline by the reviewer -
  disposition: fixed (verification.txt records the crates.io sparse-index
  evidence: version 0.4.0, cksum 7727cc116997fbc3..., yanked=false, published
  2026-11-29T20:18:45Z; inj-i0b-memdiver-04 re-verifies before pinning and
  stops per the STANDARD_RULES hard limit if unpublished).
- MINOR AGENTS.md (quality gate) - "Run before every commit (also just check,
  just ci)" implied the package/Wine lines run inside those recipes -
  disposition: fixed (wording now distinguishes just check / just ci from the
  separate just package / just wine-test recipes).
- MINOR AGENTS.md:119 - "Gimoire" misspells "Grimoire" in the read-only
  fixtures rule - disposition: waived (post-approval edits invalidate the
  reviewed snapshot; the one-word fix is carried into the next reviewed commit,
  inj-i0b-memdiver-04, and named in its record).
- MINOR AGENTS.md:16 - the Layout block lists memdiver-inject-tests/ as if it
  were a workspace member today; it is created in inj-i4-tests per DL-001 -
  disposition: waived (same carry-into-inj-i0b plan; the line will be
  annotated "(planned, created in inj-i4-tests)").

Verification: reports/inj-i0-setup/verification.txt (just check: fmt, clippy
--all-features -D warnings, cargo test --workspace 16+39 unit / 21 integration
/ 2 doc, RUSTDOCFLAGS=-D warnings cargo doc; just windows-check and
just windows-clippy for x86_64-pc-windows-gnu and i686-pc-windows-gnu; just
wine-test under WINEDEBUG=-all with workspace-local prefixes: x86_64 16+39
unit / 20 integration / 2 doc, i686 16+39 unit / 21 integration / 2 doc, all
0 failed; cargo package --list for both published crates). Not run: the
opt-in wine32-tests suite (no call-mechanism change; code untouched) and the
MSRV 1.85 toolchain (not installed locally; CI runs it).

Ported sources and tests: none (setup commit; no code replaced or removed).
Review-tooling files (.agents/, .claude/, .hermes/, .kimi-code/, .omp/,
scripts/review-snapshot.sh) were installed by the owner and are committed
as-is; they were verified identical to the extraction-handoff originals
(frontmatter description adaptations aside) and their YAML parses.

No-degradation check: pass. The change is additive; no existing crate, test,
lint, workflow or documented behaviour was modified. Workspace Cargo.lock only
gains the two new zero-dependency workspace packages. .github/workflows/ci.yml
untouched.

Waivers: findings 5 and 6 above (AGENTS.md spelling and layout annotation),
both to be fixed in the inj-i0b-memdiver-04 commit.
