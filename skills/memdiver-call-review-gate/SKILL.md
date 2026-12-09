---
name: memdiver-call-review-gate
description: "Use before every memdiver-call / memdiver-inject commit, push, or release: quality gates, independent read-only review rounds (max 5), review record, and commit flow."
---

# Verification and independent review gate

Every commit requires a passing quality gate on the exact staged tree and an
`APPROVED` verdict from an independent read-only reviewer that did not write
the code. Self-approval is not a review.

## When to use

Before every commit, push, or release, or when modifying the review gate,
standing rules, or CI checks.

## Procedure

### 1. Pre-review self-check and quality gate

1. Inspect the working tree and diff (`git status --short`, `git diff`,
   `git diff --cached`). Confirm no debug leftovers (`dbg!`, `println!` in
   library crates), no unrelated edits, no generated files (`target/`,
   `.wine*/`), no committed `[patch.crates-io]` or path overrides for
   `memdiver`/`memdiver-image`, no GitHub Actions workflow edits, and every
   new `unsafe` in `-sys` crates has a `// SAFETY:` comment.
2. Stage exactly the intended files (`git add <paths>`).
3. Run the repo quality gate on the staged tree:

```sh
just check           # fmt-check, clippy, test, doc-test, doc
just ci              # check + windows-check, windows-clippy (x86_64 and i686)
```

When touching Windows, calling-convention, thunk, or injection code, also run
`just wine-test` (and the opt-in `wine32`/`wine64` suites in `AGENTS.md` when
touching Linux-to-Wine paths) when Wine and MinGW-w64 are available. Before a
release-shaped commit, run `just package` (and check `memdiver-inject` /
`memdiver-inject-sys` with `cargo package --list` when publishing them). Never
commit with a failing gate; if a platform check genuinely cannot run locally,
state why in the dispatch and commit body.

4. Compute the reviewed diff SHA-256 on the staged tree:

```sh
git diff --cached | sha256sum
```

State the SHA-256 in the reviewer dispatch and review record. Do **not** create
`.diff` snapshot files, manifests, attestations, saved CI logs, or
`round-<n>.md`.

### 2. Dispatch independent read-only reviewer (max 5 rounds)

1. Dispatch the reviewer through the executing agent's own native subagent
   mechanism — **never** shell out to another agent's CLI:
   * Hermes: `delegate_task`
   * Claude Code: `.claude/agents/reviewer.md` (`Read`, `Grep`, `Glob` only —
     never add `Bash`)
   * Kimi Code: `.kimi-code/agents/reviewer.md` (`Read`, `Grep`, `Glob` only —
     never add `Bash`)
   * DeepSeek Harness: `subagent`
   * Antigravity: `define_subagent` with `EnableWriteTools: false`,
     `EnableMCPTools: false`, `EnableSubagentTools: false` and `invoke_subagent`
   For harnesses without an agent-file mechanism (Antigravity `define_subagent`,
   Hermes `delegate_task`, DeepSeek Harness `subagent`), pass the reviewer
   instructions from `.claude/agents/reviewer.md` (read-only rule, severity,
   review budget, and categories) as the reviewer's system prompt.
2. The reviewer must not modify, stage, commit, or push. Read-only inspection
   (including read-only shell commands like `git status`, `git diff`, `git log`
   where the harness provides a shell) is allowed and does not invalidate the
   review. Where the runtime cannot restrict tools, audit the transcript after
   the run; any review that mutates the worktree or index is invalid and is not
   an approval.
3. **Never wait by sleeping or polling.** After dispatching, end the turn and
   let the harness notify you when the verdict arrives.
4. Include in every dispatch:
   * Task summary and scope
   * Base SHA (`git rev-parse --short HEAD`)
   * Changed file list (`git diff --cached --name-status`)
   * Reviewed diff SHA-256 (`git diff --cached | sha256sum`)
   * Gate recipes that ran and their results (and any local skips)
   * Runner and model
   * Round and cap: `"Review N of 5 — M rounds left"`. On round 4 note one
     round remains after it; on round 5 state: `"Review 5 of 5 — final round:
     report every BLOCKER and MAJOR now; there is no later round."`
   * On rounds 2–5, list each fix since the previous round (finding -> what
     changed where) and carry forward earlier `BLOCKER`/`MAJOR` findings with
     their dispositions so the reviewer verifies fixes and regressions.
5. Remind the reviewer to stay lean: `BLOCKER` or `MAJOR` only for a concrete
   defect in shipped behaviour, a broken `AGENTS.md` layering/safety/dependency
   rule or `unsafe` soundness issue, a check/test that would pass wrongly, or
   an unapproved weakening of the gate/rules/lints. Wording, formatting,
   hypothetical hardening, and host noise (such as Wine/Mesa Vulkan notices)
   are `MINOR` or omitted. Do not audit historical `reports/`.

### 3. Handle the verdict

* **Budget cap:** Maximum **5 completed reviews** per commit. A dispatch that
  returns no verdict (outage, quota, error) or fails the read-only transcript
  audit does not count and is redispatched on the same diff.
* **`CHANGES REQUIRED`:** Fix every `BLOCKER` and `MAJOR` with the smallest
  change needed (do not add extra machinery), re-run the quality gate on the
  updated staged tree, recompute `git diff --cached | sha256sum`, and dispatch
  the next round. If round 5 still returns `CHANGES REQUIRED` with a `BLOCKER`
  or `MAJOR`, **do not commit** — stop and report the open blocker to the
  owner.
* **`APPROVED`:** Every `MINOR` finding must be either fixed (which requires a
  re-review if code/docs changed) or waived in writing in the review record.

### 4. Record and commit

1. Write a short review record at `reports/reviews/<task>.md`:

```markdown
# Review: <task>

- Reviewed diff SHA-256: `<sha256>` (staged change without this record)
- Base SHA: `<short-sha>` (<subject>)
- Rounds: <N> of 5
- Reviewer: `<runner>` (`<model>`, read-only subagent; worktree and index unchanged)
- Verdict: APPROVED
- Findings:
  - None (or `<severity> <file:line> - <issue> - disposition: fixed / waived (<reason>)`)
```

2. Stage **only** `reports/reviews/<task>.md` (`git add reports/reviews/<task>.md`).
   Editing any other file after approval invalidates the review and requires a
   new review round.
3. Confirm `git status --short` shows only the reviewed files plus the new
   review record.
4. Commit with a focused conventional commit message. In the commit body, state
   which gate recipes ran and their results (including Wine results or checks
   unavailable locally) and cite `Reviewed: reports/reviews/<task>.md (<N> of 5, APPROVED)`.
5. Push `main` to `origin` after committing; a task is not finished until
   committed and pushed. Never force-push and never run `cargo publish`.

## Invariant checklist for reviewers and implementers

* **Layering & unsafe:** `memdiver-call` and `memdiver-inject` keep
  `#![forbid(unsafe_code)]`. All FFI/unsafe lives in `memdiver-call-sys` and
  `memdiver-inject-sys`, with `// SAFETY:` comments naming real invariants and
  `unsafe_op_in_unsafe_fn = "deny"`.
* **Docs, logging & errors:** `missing_docs = "deny"`; no `println!`/logging in
  library code; no `unwrap`/`expect`/`panic!` on foreign input; errors preserve
  OS error codes, operation context, and composite causes.
* **Dependency & repo rules:** Published `memdiver`/`memdiver-image` registry
  versions only in committed manifests; never modify/fork/vendor `memdiver`;
  no `cargo publish`, no GitHub Actions or repo settings changes.
* **Target & injection safety:** Tests run only against fixture processes they
  start; remote memory, handles, and suspended threads are cleaned up/resumed
  on every exit path; ABI/calling-convention/stack-alignment/relocation bounds
  are validated before writing or invoking target code.
* **Tests:** New behaviour is exercised by tests that can fail on regression;
  Linux native and Windows x86_64/i686 cross-checks (and Wine where applicable)
  match what is claimed.

## Pitfalls

* Never skip independent review because a diff is "small" or "docs-only".
* Never create `.diff` snapshot files, manifests, attestations, saved CI logs,
  or `round-<n>.md`.
* Never sleep or poll waiting for a reviewer subagent.
* Never modify code or docs after `APPROVED` without running another review
  round; only `reports/reviews/<task>.md` may be added after approval.
* Weakening this skill, reviewer definitions, `AGENTS.md` rules, or lints
  without explicit owner approval and a commit note is a `BLOCKER`.
