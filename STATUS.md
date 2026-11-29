# Extraction status

- Previous pushed commit: none (first commit of work package 3).
- Previous review task: none yet.
- Current phase: I0 (`inj-i0-setup`) — setup: AGENTS.md, contract docs, review
  tooling, Justfile, workspace members for `memdiver-inject`/`memdiver-inject-sys`.
- Completed phases: (none).
- Active constraints: `~/repos/grimoire` and `~/repos/memdiver` are read-only
  fixtures; every commit requires a blocking extraction review
  (`extraction-review-gate`); nothing is published — the owner publishes in the
  order memdiver 0.4 (done) → memdiver-call 0.4 → memdiver-inject 0.4
  (see `docs/extraction/DECISION_LOG.md` DL-002); injection tests only against
  fixture processes started by the tests.
