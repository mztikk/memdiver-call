# Review: inj-i0b-memdiver-04

Plan sections / phase ids: memdiver-inject-development I0b (move memdiver-call
and memdiver-call-sys onto published memdiver 0.4, bump to 0.4.0, keep every
test passing, record the release order); extraction-plan-v2 section 5
dependency-strategy constraints.

Diff: reports/reviews/inj-i0b-memdiver-04.diff
Diff SHA-256: d5a5f02185ad202af86cb02510d142343403c7c2971b705221e693f213ebdc61

Attestation: the committed diff equals the reviewed snapshot; only this record
and the snapshot were added after approval.

Reviewer: extraction-reviewer (read-only subagent, no shell, did not write the
code).

Verdict: APPROVED

Findings:
- MINOR reports/inj-i0b-memdiver-04/verification.txt:34 - the native gate was
  recorded without per-suite counts - disposition: waived (counts recorded in
  this record; see "Native count comparison" below).
- MINOR memdiver-call-sys/CHANGELOG.md:11-13 - "the public memdiver-call-sys
  API is unchanged" is imprecise because public signatures carry memdiver
  types whose identity moves with memdiver 0.4 - disposition: waived, carried
  into the inj-i1-design commit (the 0.4.0 -sys entry will be amended to note
  that consumers must also move to memdiver 0.4; named in that commit's
  record).
- MINOR AGENTS.md:90-91 - the documented wine32 command lacks
  `-- --test-threads=1` while the recorded run used it - disposition: waived
  (evidence below shows the flag is not load-bearing: the suite's SERIAL mutex
  enforces exclusivity, and the suite passes without the flag; the documented
  command is safe as written). The belt-and-braces flag will still be added to
  the AGENTS.md/README command lines in the inj-i1-design commit alongside the
  carried CHANGELOG fix.
- MINOR reports/reviews/inj-i0b-memdiver-04.md - record absent at review time
  (expected by gate step 7) - disposition: fixed (this record).

Native count comparison (review finding 1):
cargo test --workspace --locked on the final tree:
test result: ok. 17 passed (memdiver-call unit); 43 passed (memdiver-call-sys
unit); 22 passed (memdiver-call-tests integration); 2 passed (doc tests);
0 failed everywhere.
The Wine suites run 16/39/20(x86_64)+21(i686) because several tests are
Linux-only (cfg(target_os = "linux")); the native run includes them. The same
native counts hold for the I0 tree (no .rs file changed between the two
snapshots). Correction to reports/inj-i0-setup/verification.txt: its native
line ("16 + 39 unit, 21 integration") accidentally repeated the Wine counts
and undercounted; the correct native counts are 17 + 43 unit, 22 integration,
2 doc. This record states the corrected comparison as the review requested.

wine32 without the serial flag (review finding 3):
MEMDIVER_CALL_WINE32_FIXTURE=<fixture> WINEPREFIX=<prefix> WINEDEBUG=-all
cargo test -p memdiver-call-tests --features wine32-tests --test wine32
-> test result: ok. 13 passed; 0 failed. The SERIAL mutex (and the documented
code-review finding 26 note) makes --test-threads=1 belt-and-braces only.

Verification: reports/inj-i0b-memdiver-04/verification.txt (just check;
windows-check; windows-clippy; both Wine suites with counts matching the I0
Wine baseline exactly; wine32 suite 13/13 via MEMDIVER_CALL_WINE32_FIXTURE per
DL-003; cargo package --list 12/18 files; cargo tree -d clean; memdiver 0.4.0
crates.io publication evidence: sparse-index cksum 7727cc11... matches the
Cargo.lock checksum). Not run: MSRV 1.85 toolchain (CI job), native msvc
targets (CI only).

Ported sources and tests: none (dependency bump; zero .rs source changes, so
no behaviour change and no test movement).

No-degradation check: pass. All existing tests pass unchanged on Linux native,
Wine x86_64 and i686 (counts identical to the I0 baseline), and the opt-in
wine32 suite passes 13/13. Manifests pin the published memdiver 0.4.0 from the
registry; no patch or path override is committed. The only new lockfile
packages are memdiver-image 0.4.0 and memdiver-local 0.4.0 (direct deps of the
memdiver 0.4 facade). The two AGENTS.md edits in this diff are exactly the
inj-i0-setup waivers, verified against that record.

Waivers: findings 1-3 above; the carried fixes for findings 2 and 3 are due in
the inj-i1-design commit.
