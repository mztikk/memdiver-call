# AGENTS.md — memdiver-call workspace

An independent implementation of remote function calls on top of the published
[`memdiver`](https://crates.io/crates/memdiver), plus
`memdiver-inject`, the home of PE manual mapping and DLL injection mechanics.
See [`README.md`](README.md) for the feature matrix and platform requirements.

## Layout

```text
memdiver-call/          Safe API crate (#![forbid(unsafe_code)])
memdiver-call-sys/      Unsafe platform mechanism (all FFI lives here)
memdiver-call-tests/    Fixture binary and end-to-end tests (publish = false)
memdiver-inject/        Safe injection API crate (#![forbid(unsafe_code)])
memdiver-inject-sys/    Unsafe injection mechanism (thread hijack FFI)
memdiver-inject-tests/  Injection fixtures and end-to-end tests (publish = false)
docs/                   Design notes, briefs, reviews
skills/                 Agent skills (symlinked into .agents/.claude/.hermes/.kimi-code/.dsh)
reports/reviews/        Short independent review records per commit
```

## Layering and unsafe policy

* Safe API crates (`memdiver-call`, `memdiver-inject`) carry
  `#![forbid(unsafe_code)]`. All FFI and raw mechanism lives in the `-sys`
  crates. There is no third place for `unsafe`.
* Every `unsafe` block in a `-sys` crate has a `// SAFETY:` comment naming the
  invariant that makes it sound. `unsafe_op_in_unsafe_fn` is denied.
* `missing_docs = "deny"` everywhere: every public item is documented.
* No `println!`/logging in library code (examples and fixtures may print).
  No `unwrap`/`expect`/`panic!` on foreign input in library code.
* Errors keep the OS error code and operation context; composite failures keep
  both causes (see `memdiver_call::Error`).

## Dependency policy

* Depend only on the **published** `memdiver` facade (`memdiver` and, for
  injection work, `memdiver-image`). Never modify, fork, vendor, or patch
  `memdiver`.
* A temporary `[patch.crates-io]` or path override is allowed only while a
  required version is unpublished, is development-only, and is **never
  committed**. Committed manifests pin published registry versions only.
* `memdiver-call` is consumed by Runeforge; its public API changes ripple.
* Never run `cargo publish`; the owner publishes. Never add GitHub Actions
  workflows or change repository settings.

## Quality gate

Run before every commit. `just check` covers the host gate and `just ci` adds
the Windows cross-checks; the `cargo package` and Wine lines below are separate
recipes (`just package`, `just wine-test`) and are also expected green before a
release-shaped commit:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps          # RUSTDOCFLAGS="-D warnings" preferred
cargo check --workspace --all-targets --target x86_64-pc-windows-gnu
cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
cargo check --workspace --all-targets --target i686-pc-windows-gnu
cargo clippy --workspace --all-targets --target i686-pc-windows-gnu -- -D warnings
cargo package --list -p memdiver-call
cargo package --list -p memdiver-call-sys
```

Windows targets are type-checked and clippy-linted on **every** commit and
exercised under Wine (below). Linux is tested natively.

## Windows tests under Wine

Headless, workspace-local prefixes (gitignored `.wine*/`), no windows on the
owner's desktop, no mouse, no audio:

```sh
WINEPREFIX="$PWD/.wine-x64" WINEDEBUG=-all \
    CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine \
    cargo test --workspace --target x86_64-pc-windows-gnu

WINEPREFIX="$PWD/.wine-wow64" WINEDEBUG=-all \
    CARGO_TARGET_I686_PC_WINDOWS_GNU_RUNNER=wine \
    cargo test --workspace --target i686-pc-windows-gnu
```

The opt-in native-Linux-to-Wine-`x86` suite needs Wine, MinGW, and a prebuilt
i686 fixture (see `memdiver-call-tests/tests/wine32.rs`):

```sh
cargo build -p memdiver-call-tests --target i686-pc-windows-gnu --bin memdiver-call-fixture
WINEPREFIX="$PWD/target/wine32-test-prefix" WINEDEBUG=-all \
    cargo test -p memdiver-call-tests --features wine32-tests --test wine32 \
    -- --test-threads=1
```

The 64-bit counterpart needs a prebuilt `x86_64` fixture (see
`memdiver-call-tests/tests/wine64.rs`):

```sh
cargo build -p memdiver-call-tests --target x86_64-pc-windows-gnu --bin memdiver-call-fixture
WINEDEBUG=-all cargo test -p memdiver-call-tests --features wine64-tests --test wine64 \
    -- --test-threads=1
```

Wine proves the mechanism; it does not enforce Control Flow Guard or CET, so
native Windows CI is authoritative for those mitigations.

## Injection safety

Injection is invasive. Tests run **only** against fixture processes started by
the tests themselves, never against any other process. Nothing touches the
owner's running games or desktop session.

## Independent review gate

Every commit requires an `APPROVED` verdict from an independent reviewer that
did not write the code. Self-approval is not a review. Load the
`memdiver-call-review-gate` skill before every commit.

* **Native read-only subagent dispatch.** The executing agent dispatches the
  reviewer as a read-only subagent through its own native mechanism: Hermes
  `delegate_task`, Claude Code `.claude/agents/reviewer.md`, Kimi Code
  `.kimi-code/agents/reviewer.md` (both definitions have only `Read`, `Grep`,
  `Glob` — never add `Bash`), DeepSeek Harness `subagent`, or Antigravity
  read-only subagent (`define_subagent` with `EnableWriteTools: false`,
  `EnableMCPTools: false`, `EnableSubagentTools: false` and `invoke_subagent`).
  Never shell out to another agent's CLI for reviews. The reviewer must not
  modify, stage, commit, or push; read-only inspection (including read-only
  shell commands such as `git status`, `git diff`, `git log` where the harness
  provides a shell) is allowed and does not invalidate the review. Where the
  runtime cannot restrict a subagent's tools, audit the transcript after the
  run; a review that changes the worktree or index is not an approval.
* **Never wait by sleeping or polling.** After dispatching the reviewer through
  the native subagent mechanism, end the turn and let the harness notify you
  when the verdict arrives. Do not run `sleep`, repeated status/output checks,
  or shell loops to watch for it.
* **Max 5 review rounds per commit.** Every dispatch states the round and the
  cap (e.g., `"review 2 of 5 — three rounds left"`), and round 5 states that it
  is final so the reviewer reports every remaining `BLOCKER` and `MAJOR` now. A
  sixth round is not run: if round 5 still returns `CHANGES REQUIRED` with a
  `BLOCKER` or `MAJOR`, do not commit — stop and report the blocker to the
  owner. A dispatch that fails to return a verdict (outage, quota, error) or
  fails the read-only audit does not count against the budget and is
  redispatched on the same staged diff.
* **Lean reviewer.** `BLOCKER` or `MAJOR` only for a concrete defect in shipped
  behaviour, a broken layering/safety/dependency rule or unsafe soundness bug,
  a check or test that would pass wrongly, or an unapproved weakening of the
  gate/rules/lints. Wording, formatting, hypothetical hardening, and host noise
  (such as Wine/Mesa Vulkan notices) are `MINOR` or omitted. The reviewer does
  not audit historical `reports/` beyond gate integrity.
* **Staged diff hash and short record (no snapshot files).** Stage exactly the
  intended changes, run the quality gate on the staged tree, and compute the
  reviewed diff SHA-256 with `git diff --cached | sha256sum`. Do not create
  `.diff` snapshot files, manifests, attestations, saved CI logs, or
  `round-<n>.md`. After `APPROVED`, write the short record
  `reports/reviews/<task>.md` (reviewed diff SHA-256, base SHA, `"N of 5"`,
  reviewer runner/model, verdict, and findings with dispositions) and stage
  only that record before committing. Any other edit after approval invalidates
  the review and requires a new round.
* **Fix and disposition.** Fix `BLOCKER` and `MAJOR` findings with the smallest
  change needed (no extra machinery) and re-review on the next round. `MINOR`
  findings are fixed or waived in writing in the review record.
* **Commit and push.** Commit and push to `origin main` after every task whose
  gate and review pass; a task is not finished until committed and pushed.
  State in the commit body which gate recipes ran and their results (including
  Wine/platform checks and any check unavailable locally), and reference the
  review record. Never force-push.
* **Gate integrity.** Weakening the reviewer definition,
  `memdiver-call-review-gate`, these standing rules, or workspace lints/checks
  requires explicit owner approval and a note in the commit message. The
  reviewer treats an unapproved weakening as `BLOCKER`.

## Skills (load before the matching work)

| Skill | Use when |
|---|---|
| `memdiver-call-review-gate` | Before every commit, push, or release: quality gates, independent review rounds (max 5), review record, and commit flow. |
