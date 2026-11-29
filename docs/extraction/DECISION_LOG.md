# Decision log — extraction work package 3 (memdiver-inject)

Contract: `docs/extraction/extraction-plan-v2.md`. Deviations from the plan or
from `STANDARD_RULES` are recorded here; unrecorded deviations are review
BLOCKERs. Entries are never rewritten; superseding decisions get their own
entry.

## DL-001 — crate split for memdiver-inject (task `inj-i0-setup`)

Plan section: extraction-plan-v2 §6 (decision 8), memdiver-inject-development
I0.

Decision: `memdiver-inject` is the safe API crate (`#![forbid(unsafe_code)]`)
and `memdiver-inject-sys` the unsafe mechanism crate (thread hijacking and
other FFI), mirroring the `memdiver-call` / `memdiver-call-sys` layering that
the repo already uses and the `memdiver-sys`/`memdiver-core` split in memdiver.
End-to-end tests and fixtures live in a separate `memdiver-inject-tests` member
(`publish = false`), created in `inj-i4-tests`, instead of growing
`memdiver-call-tests`: injection needs its own DLL fixtures and host-process
fixtures and must not couple the remote-call suite to them. The new crates
inherit the workspace package metadata and lints (identical to
`memdiver-call`). Because they inherit `workspace.package.version`, the new
crates version with the workspace release train: `memdiver-inject` and
`memdiver-inject-sys` ship as 0.4.0 alongside `memdiver-call` 0.4.0.

## DL-002 — memdiver 0.4 dependency and owner release order (task `inj-i0b-memdiver-04`)

Plan section: extraction-plan-v2 §5 constraints (publish order), skill I0b.

Decision: `memdiver-call` and `memdiver-call-sys` move to the published
`memdiver = "0.4"` (memdiver 0.4.0 was published to crates.io on 2026-11-29 by
the owner; no local path override is needed and none is committed) and bump to
0.4.0. Release order the owner must follow on crates.io:

1. `memdiver` 0.4.0 — **already published** (2026-11-29).
2. `memdiver-call-sys` 0.4.0, then `memdiver-call` 0.4.0.
3. `memdiver-inject-sys` 0.4.0, then `memdiver-inject` 0.4.0 (after I6).

Rationale: Runeforge depends on `memdiver-call` and will move to memdiver 0.4;
the memdiver-call 0.4 release must exist before Runeforge's migration can pin
it. This task prepares the releases and never publishes.
