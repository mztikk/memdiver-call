# Review: call-wine-exc-repro-tests
Diff SHA-256: 7b607606ab908870e2e5d79a1e562a02b4c69ee98bf14165c9eca62a972dc501
Review rounds: 1 of 5
Verdict: APPROVED
Findings:
- none at BLOCKER or MAJOR; no actionable MINOR. The reviewer confirmed: both
  regression tests genuinely require the `126ba25` fast-fail fix and fail against
  a reverted fix (`UndispatchedException` has no other producer; the assert
  rejects a bare `Signal`), the native test's `ping()` truly detects a dead or
  stuck target, the new fixture's `unsafe` blocks each carry a correct `SAFETY`
  rationale, the optional Windows-target-only `hookrys`/`windows-sys` deps and
  the `required-features` bin stay out of the host and default Windows gates
  (host `--all-features` builds the `#[cfg(not(windows))]` stub only), and the
  `#[cfg(target_os = "linux")] wedge` field is symmetric with its READY print so
  the under-Wine runs never call `number("wedge")`. Published crates unmodified.
