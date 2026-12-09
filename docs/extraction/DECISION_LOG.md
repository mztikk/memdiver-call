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

## DL-003 — wine32 harness fixture discovery on the per-unit artifact layout (task `inj-i0b-memdiver-04`)

Discovered during `inj-i0b-memdiver-04`, recorded per the extraction-migration
rule that discovered fixes are not mixed into a migration commit.

Finding: `memdiver-call-tests/tests/wine32.rs::target_directory()` walks three
parents up from `std::env::current_exe()`, assuming the classic
`<target>/<profile>/deps/<bin>` artifact layout. The toolchain installed here
(rustc/cargo 1.100) places test binaries under
`<target>/<profile>/build/<package>/<hash>/out/<bin>` (there is no
`target/debug/deps`), so the walk resolves to
`target/debug/build/memdiver-call-tests` and the built-in fixture lookup fails
("missing 32-bit fixture"). This predates the memdiver 0.4 bump and is not
caused by it; the native `tests/remote_call.rs` suite is unaffected because its
fixture locator falls back to the compile-time `CARGO_BIN_EXE_*` path.

Decision: for this task the opt-in suite is run with the documented
`MEMDIVER_CALL_WINE32_FIXTURE` environment override (the suite's own extension
point for fixture location), which makes all 13 tests pass; no harness code is
changed here. The harness lookup deserves a small dedicated fix (prefer the
override, then the parent-layout walk with the per-unit layout handled) in a
separate reviewed commit; owner follow-up.

## DL-004 — HijackThread is i686-only in memdiver-inject (task `inj-i1-design`, review MAJOR 1 context)

Scope decision recorded with the I1 design review's required fixes.

The source's hijack execution is i686-only (`CONTEXT_CONTROL_X86`, a 32-bit
push/call/popad trampoline), and the task skill itself describes it as "thread
hijack with a generated i686 trampoline". The library keeps `HijackThread` as
an i686-only execution method: on x86_64 targets `Injector::inject` rejects it
with `Unsupported` before touching the target. The I4 matrix is therefore:
both execution methods on `i686-pc-windows-gnu`; `RemoteThread` (plus the
documented `HijackThread` rejection) on `x86_64-pc-windows-gnu`. An x64
hijack would be a new mechanism, not a port; it needs an owner decision before
anyone builds it. Related: x64 address-width re-expressions (report module
base as `u64`, full-width import base comparison) are specified in
`docs/inject-design.md` sections 3-4; they strengthen, never weaken, the
i386 behaviour preserved exactly per `reports/inj-i1-design/parity.md`.

## DL-005 — PE32+ (x64) support in the mapping core (task `inj-i2-mapping-core`)

Skill I2 allows PE32+ "only if it can be done without weakening any
rejection"; I4 requires x86_64 end-to-end manual map, so the support is
required and is implemented additively (design section 4): relocation type 10
(DIR64) is accepted for 64-bit images only and type 3 (HIGHLOW) for 32-bit
images only (wrong-bitness types keep the `unsupported relocation type N`
rejection), the TLS directory check uses the 40-byte PE32+ form, and address
arithmetic is full-width. The i386 rejection set and messages are otherwise
unchanged; the machine rejection message becomes `manual mapping requires a
PE32 i386 or PE32+ amd64 DLL` (the only message change, reflecting the
extended accepted set). The i686 entry stub is byte-identical; the x64 entry
stub is new with the same context semantics and stage numbering.

## DL-006 — PE32+ import walk and machine/magic coherence (task `inj-i2-mapping-core`, review MAJOR 2/MINOR 3)

The mapping core accepts PE32+ images (DL-005), so `import_plan` walks the
bitness-correct thunk form: PE32 keeps the source's u32 slots, bit-31
ordinal flag and 4-byte IAT stride verbatim; PE32+ uses u64 slots, the bit-63
ordinal flag and 8-byte IAT slots (the `IMAGE_THUNK_DATA64` form), with the
same bounds checks, limits and preserved messages. The I3 writer patches
slots of the matching width. Bitness is taken from the optional-header magic
(`memdiver-image`'s `is_64_bit`), and machine/magic incoherent pairs are
rejected (memdiver-image rejects them at parse; the mapping check is defence
in depth) with the preserved machine rejection. Both are additive: no
rejection or message of the PE32 path changed.
## DL-007 — x64 load verification, dependency-load checks and bitness coherence (task `inj-i3-windows-mechanism`)

The x64 `LoadLibraryW` result is a DWORD-truncated HMODULE (design section 3),
so on x64 the module base is derived from the verified module lookup and the
zero-DWORD failure semantics of the source are kept as the fallback matrix
(successful lookup wins; lookup failure with zero exit fails with the
preserved `load_library_failed` message; lookup failure with nonzero exit
fails with an extended message). On PE32 the source's exact semantics stand
(exit code is the complete HMODULE). The same verified lookup is applied to
dependency loads inside import resolution (bare dependency names match by
file name), so a truncated exit code is rescued rather than falsely failing
a dependency (see the `inj-i4-tests` clarification below for the semantics
actually implemented and its one residual corner).
Additive rejection: manual map refuses images whose bitness does not match
the target process (`Unsupported`) before touching the target — the source
had no x64 world; executing the entry stub would corrupt a mismatched
target. No source rejection or message is weakened.

Clarified by `inj-i4-tests`: dependency loads keep the source's exit-code
semantics and the verified lookup only rescues a truncated zero exit code.
Api-set dependency names (`api-ms-win-crt-*.dll`) load successfully but map
as their real module (`ucrtbase.dll`), so requiring lookup success under the
alias would falsely fail every such dependency; the end-to-end tests pin
this behaviour. (This narrows the earlier absolute wording: a truncated
zero exit code is rescued by the lookup, and the residual corner below is
the one case that still fails.) The top-level x64 matrix (design section 3)
is unchanged.
One residual corner remains: an api-set dependency whose module is mapped on
an exact 4 GiB boundary (truncated exit code 0, alias unmatchable) fails
closed with `load_library_failed`; the value is discarded by the resolver
and the failure is detectable and loud.
## DL-008 — trust boundary, architecture matching and target matching (task `inj-i3-windows-mechanism`, review round 2)

Three enforceable boundaries the Grimoire CLI assumed but a library cannot:
(1) manual-map import resolution loads every dependency into the injector
process with `LoadLibraryW`, executing each dependency's `DllMain` in the
caller's address space; `Injector::inject` therefore takes a `TrustedDll`
declaration — the caller's explicit trust statement for both processes
(`unsafe fn` cannot express this under `forbid(unsafe_code)`). The
declaration is not validation: dependency names come from the input PE and
resolve through the standard loader search order, so the API documents that
the caller must control that resolution context, and the declared path is
passed to the loader losslessly (native wide form) with embedded NULs
rejected (`path_invalid`). (2) The
injector's build width must match the target process: the `LoadLibraryW`
address is resolved in the injector and the entry stubs are build-specific
machine code; mismatches are rejected as `Unsupported` before touching the
target. (3) The sys hijack entry verifies that its process handle, memory
handle and thread pid name the same target (`hijack_target_mismatch`), and
that the opened thread still belongs to the target after `OpenThread`
(thread-id recycling). Supporting invariants, all fail-closed: the machine
architecture (not just pointer width) must match between injector and
target, with the main executable positively identified by name and its PE
header bounds-checked; every remote-thread start address must be
established as valid in the target (same module file and base) on every
path that runs it; the thread-owner query carries its own access right and
distinguishes a failed query from a mismatch; the DLL path travels as the
lossless native wide form with embedded NULs rejected before any precheck;
the entry-stub path write is bounded before it is issued; path identity is
decided on native wide forms plus handle identity (strict identity at
execution boundaries), with the import cache rechecked against refreshed
module snapshots; the x64 scan treats non-gap query failures as terminal;
and composite failures keep both causes. All are additive rejections; no
source rejection weakens.
## DL-009 — failure-injection substitution for the allocation leg (task `inj-i4-tests`, review MAJOR 2)

The design section 8 I4 row lists failure injection "(remote allocation
fails, import missing, protection change fails) proving no unreported remote
leaks". A deterministic mid-flow allocation failure against a live target is
not forceable under Wine (address-space exhaustion is nondeterministic and
SizeOfImage is capped before allocation). Substituted: the allocation
failure is exercised against an already-dead target — the flow fails during
target establishment (`module_snapshot`, before any allocation exists) —
and the allocation-guard cleanup is covered by the memdiver-inject-sys
keep/drop allocation tests (I3). The other two legs are exercised exactly as
written (missing dependency -> `manual_import`; write-without-read section ->
`manual_section_protect`) with set-based private-region leak proofs. If the
owner wants the literal leg, a fixture host with a scripted address-space
exhaustion mode is the follow-up.
## DL-010 — I5 mechanism adaptations (task `inj-i5-linux-native-wine`)

The native Linux -> Wine path keeps the source's flow semantics with seven
mechanism adaptations recorded here:

1. **Call results are `EDX:EAX`** (memdiver-call's i386 ABI contract, the
   full 64-bit return). Every callee on this path returns a 32-bit value in
   `EAX`, so the path narrows every result to 32 bits and discards the
   `EDX` residue.
2. **In-target `VirtualAlloc`/`VirtualProtect` take no process handle**
   (that is `VirtualAllocEx`/`VirtualProtectEx`); `FlushInstructionCache`
   does take one and receives the `GetCurrentProcess()` pseudo handle.
   The argument lists follow the in-target signatures exactly.
3. **Module spans come from the PE headers at the `LoadLibraryW` result
   base** (`SizeOfImage`), not the module list (GAPS-007). This is also the
   api-set answer: the loader maps `api-ms-win-crt-*.dll` names onto their
   real module and the headers at the returned base are that module's — the
   exact analogue of the source's `GetProcAddress(hModule, ...)` on the
   returned handle. The containment invariant survives as `rva <
   SizeOfImage`.
4. **Dependency loads keep the source's flow shape**: every dependency
   resolves through `LoadLibraryW` first (a listed module short-circuits the
   load, which also breaks the resolver's load cycle), and failures surface
   under the caller's stage code (`manual_import` in the manual-map flow)
   with the cause kept, mirroring the Windows path's wrapping.
5. **`DllMain`'s `lpReserved` is 0**: the source's entry stub passes the
   DLL path as the third argument (`entry.rs`, parity "entry: DllMain(base,
   1, path)"), but `WineInjector::manual_map` receives image bytes without a
   path. A path parameter would restore parity if the owner wants it.
6. **The load path frees its wide-path buffer unconditionally**: the
   Windows path keeps the remote argument allocation when the mechanism
   reports `argument_in_use` (inject.rs, the source's cleanup discipline);
   the wine32 mechanism does not surface that flag through
   `RemoteCaller::call`, so the buffer always frees after the call. Low
   risk (a failed call has restored the thread or the target is gone).
7. **`span_at` reads a fixed 0x400-byte header window**: a PE whose
   `e_lfanew` puts the optional header beyond that window is rejected as
   malformed instead of falling back to a larger read (observed module
   headers use `e_lfanew` 0x80-0x100).

## DL-011 — review budget: max 5 reviews per commit (owner rule)

Plan section: extraction-review-gate (process rule); applies to every commit.

Decision, set by the owner because commits had been taking 10-30 review
rounds:

1. Every commit gets at most 5 reviews. One review is one reviewer dispatch
   that returns a verdict; a dispatch with no verdict does not count and is
   listed in the record.
2. Every dispatch tells the reviewer `Review N of 5 (M left after this one)`;
   the last says it is the last and that everything that matters must be
   reported now. The reviewer definitions carry the matching rule.
3. Review 1 is a full review; later rounds are scoped to the enumerated
   fixes. Reviews 4 and 5 are for BLOCKER/MAJOR only.
4. If review 5 returns `CHANGES_REQUIRED`, the commit stops: no sixth review,
   no self-waiver of a BLOCKER/MAJOR, and nothing ships, because the gate
   still requires an `APPROVED` verdict. The open findings, the rounds used
   and a recommendation go to the owner, who decides how to proceed (for
   example narrowing or splitting the change into a new task with its own
   budget).
5. The review record carries `Review rounds: <n> of 5`.

What does not change: the reviewer's checks, the severity rules, the
requirement that every commit has an `APPROVED` record, and the snapshot
attestation. This limits the number of rounds, not the bar for approval.

Files changed: `.agents/skills/extraction-review-gate/SKILL.md`,
`.agents/skills/extraction-reviewer/SKILL.md`, the reviewer definitions under
`.agents/agents/`, `.claude/agents/`, `.omp/agents/` and `.kimi-code/agents/`,
and `AGENTS.md`.

## DL-012 — evidence layer dropped from the review gate

1. Owner decision: the written-evidence layer of the review gate cost more review rounds than it prevented defects (reviews of this repo's gate commits were mostly about verification files, logs, records, wording and host noise). Same change as hookrys DL-013.
2. The implementer runs the repo gate and states in the commit body what was run and what could not be run. No `verification.txt`, `just-*.log`, `round-<n>.md` or attestation files are required or reviewed. Port tasks still write the parity list the migration skill requires (`reports/<task-id>/parity.md`); the reviewer uses it only to check that the port is complete, not for wording. The review record is short: snapshot hash, review rounds, verdict, findings with dispositions.
3. The reviewer reports BLOCKER or MAJOR only for a concrete defect in shipped behaviour, a safety invariant or a check that would pass wrongly. It ignores records, `STATUS.md`, decision-log wording and host noise such as the Wine/Mesa RADV Vulkan notice, and says n/a for categories that do not apply ('silence on a category is a failure' is removed). Later reviews get the fix list plus the earlier BLOCKER/MAJOR findings with their dispositions and verify those.
4. Gate step 8 now has a normal path (snapshot-check plus the reviewed-hash comparison, unchanged in strength) and an explicit owner-override path: only after the owner explicitly says to ship it, the decision-log entry comes first, the final tree is staged, the repo gate (`just check` and `just ci`) and the secret-scan regex of `scripts/review-snapshot.sh` are run on exactly that staged tree, and the record keeps the last reviewer verdict and dispatched hash with waived findings marked `waived by owner`; no snapshot file is needed. This adds the owner override that DL-011 left undefined. A completed review always counts toward the cap even if a later change supersedes its approval.
5. Unchanged: independent read-only review of every commit, the 5-review cap (DL-011), BLOCKER/MAJOR block approval, and the AGENTS.md invariants.
6. Files changed: `.agents/skills/extraction-review-gate/SKILL.md`, `.agents/skills/extraction-reviewer/SKILL.md`, the four `extraction-reviewer.md` agent files (`.agents/`, `.claude/`, `.omp/`, `.kimi-code/`), `docs/extraction/DECISION_LOG.md`, `STATUS.md` and `AGENTS.md` (one sentence)
7. Existing files under `reports/` stay as history. Reversible by reverting this change.

## DL-013 — memdiver 0.5 dependency and the 0.5.0 releases (task `call-memdiver-05`)

1. memdiver 0.5.0 and hookrys 0.2.0 were published to crates.io on 2026-12-06. memdiver 0.5 adds the base-relocation reader the owner requested for Shenlong. Its breaking changes are: `memdiver_image::PeError` is non-exhaustive with new variants, windows-sys moves to 0.61, and the MSRV is Rust 1.92. The owner chose a cascade release so no process links two memdiver copies: memdiver 0.5.0, hookrys 0.2.0, then this workspace.
2. All four published crates move to 0.5.0 on `memdiver = "0.5"` and `memdiver-image = "0.5"`, with `rust-version = "1.92"`. No `[patch]` is committed, and `Cargo.lock` resolves the registry releases. `memdiver-call-tests` moves its optional `hookrys` to 0.2, so the wine-exc fixture links one memdiver.
3. `memdiver-inject-sys` declares `Win32_Security` (for `CreateRemoteThread` and `CreateFileW`) and `Win32_System_Kernel` (for its thread-context calls). It had both only through unification with memdiver 0.4's windows-sys 0.59, and without them its Windows build fails with E0432. `just windows-check` builds `--workspace`, which unifies in `memdiver-call-sys`'s own `Win32_Security` and hid the first gap. Review 1 found it, so this release also checks each published crate on its own for both Windows targets (`cargo check -p <crate> --all-targets --target <t>`).
4. At the new MSRV, clippy's `collapsible_if` applies to let-chains. Eight nested `if`s were rewritten as let-chains by `cargo clippy --fix`, restricted to that lint, with the same evaluation order and no behaviour change:
   - five in `memdiver-call-sys`;
   - one in `memdiver-call`;
   - two in `memdiver-call-tests`.
5. Publishing: DL-002 and `AGENTS.md` say the owner publishes. For this cascade the owner explicitly authorized the agent, in their own conversation on 2026-12-06, to push `main` and run `cargo publish` after the approved commit; they chose "Yes, push and publish" over "Push only, I publish". The order is `memdiver-call-sys`, `memdiver-call`, `memdiver-inject-sys`, `memdiver-inject`, all 0.5.0. The authorization covers this release only; DL-002's standing rule is unchanged.
6. Owner follow-up: `.github/workflows/ci.yml` still pins its MSRV job to Rust 1.85, so that job fails from this release on (memdiver 0.5 needs 1.92). `AGENTS.md` keeps workflow changes with the owner, so the agent did not change the pin. The owner should move it to 1.92.


## DL-014 — in-process calls, 64-bit Wine targets and the 0.5.1 releases (task `call-local-wine64`)

1. Request: Shenlong, the owner's in-process agent, calls client functions through private `thiscall` thunks because `memdiver-call` had no in-process call (Shenlong DL-040). The owner asked for that API here and widened it to 64-bit: in-process calls for `x86` and `x86_64`, and a native Linux caller into a 64-bit Windows PE under Wine, in one release.
2. In-process calls (`local::LocalFunction<N>`): the `unsafe` call lives in `memdiver-call-sys`, because the safe crate forbids `unsafe` (an `unsafe fn` included); `memdiver_call::local` re-exports it and `LocalError` converts into `Error`. The argument count is a const generic checked at compile time. `new` refuses a null address, an address outside an executable region of the calling process (read through a read-only `memdiver` handle), and a convention the platform lacks; on `x86` it validates wide declarations once, as the remote path does. A call allocates nothing (fixed six-argument layout, twelve stack slots), so it is usable inside a hook. The `x86` thunk keeps `ESP` in `EDI`, aligns to 16, pushes the slots and loads `ECX`/`EDX`, so caller- and callee-cleanup conventions restore alike. The `x86_64` thunk keeps `RSP` in `R12`; the Windows variant reserves the 32-byte shadow space with arguments five and six above it, and the SysV variant passes six registers with `AL = 0`. A floating-point return is outside the `# Safety` contract (the `x87` stack must be empty at exit).
3. Wine 64-bit targets: `wine` is a shared core with one convention per bitness. The 32-bit convention keeps 0.5.0's checks and messages. A 64-bit target cannot tell PE code by `CS` (Wine's Unix side also runs at `CS = 0x33`), so a safe point, and a stop used without one, must lie inside a mapped `x86_64` PE32+ image. That image starts at the nearest file-backed PE header at or below the address: Wine maps a 64-bit image's header page from the file and its `.text` as an anonymous mapping, as observed for the fixture. The walk stops 4 GiB below the address, the widest `SizeOfImage`. The frame has `RSP % 16 == 8` at entry: a return address, 32 zeroed shadow bytes, then arguments five and six. `RCX`/`RDX`/`R8`/`R9` carry arguments one to four, `RAX = 0`, `orig_rax = -1`, `DF`/`TF` are cleared, and the result is `RAX`. Other conventions and wide declarations are refused.
4. Constructors: `open_wine64`/`new_wine64` are new, and `open_wine`/`new_wine` keep their 0.5.0 contract (32-bit only, a 64-bit PE is refused). Published `memdiver-inject` 0.5.0 documents `unsupported` at open for any target that is not a 32-bit PE, and it resolves `memdiver-call` 0.5.1, so widening `open_wine` would break that contract. Detection takes the requested bitness and uses the first `.exe` of it, as 0.5.0 did for 32-bit.
5. Versioning: `memdiver-call` and `memdiver-call-sys` 0.5.1, with additive changes only. Their manifests carry the version because the workspace version is that of the inject crates, which stay 0.5.0 and are not republished (`memdiver-inject` keeps its own `memdiver-call = "0.5.0"` requirement). `memdiver_call_sys::wine32` stays as a wrapper with its 0.5.0 interface and messages; published `memdiver-call` 0.5.0 compiles against `memdiver-call-sys` 0.5.1 on all three targets (checked with a `[patch]` scratch crate).
6. DL-003 follow-up closed: `memdiver-call-tests/tests/wine32.rs` finds the target directory from `CARGO_TARGET_DIR` or the workspace `target/` beside `CARGO_MANIFEST_DIR`, and the suite runs without the fixture override. The new `wine64` suite (feature `wine64-tests`, `x86_64` fixture, prefix `target/wine64-test-prefix`) uses the same lookup.
7. Publishing: DL-002 and `AGENTS.md` say the owner publishes. For this release the owner, in their own conversation on 2026-12-07, told the agent to make the change "and publish a release", then widened it to both 64-bit parts. The agent pushes `main` and runs `cargo publish` for `memdiver-call-sys` 0.5.1, then `memdiver-call` 0.5.1, after the approved commit. The authorization covers this release only; DL-002's standing rule is unchanged.

## DL-015 — floating-point arguments and return values in 0.5.1 (task `call-float-args`)

1. Request: after the in-process and Wine 64 change (DL-014, commit `cdee180`, not yet published) the owner asked whether only pointer arguments were supported, and on the answer (integers and pointers only) asked for `float`/`double` support. It goes into the same 0.5.1 release, before publishing.
2. Model: values stay in the `u64` slots as their IEEE 754 bits. `CallOptions::with_float_arguments(&[(index, Float)])` and `with_float_return(Float)`, and the same two methods on `LocalFunction`, declare them; `memdiver_call::Float` is the sys type re-exported, so the remote and in-process APIs share it. The sys crate takes one `Signature` (wide indices, float indices, float return) and resolves it into a class per argument: integer, wide, `f32`, `f64`. Each list replaces its own earlier declarations; an index may not be declared twice or both wide and floating-point, and an `f32` value must fit in 32 bits. An `f32` result is the low 32 bits.
3. Placement: `x86` puts an `f32` in one stack slot and an `f64` in two, low word first; `fastcall` gives `ECX`/`EDX` to the first two integer arguments and skips floating-point ones (MSVC, Clang and rustc agree); a `thiscall` `this` must be an integer. Microsoft x64 reads argument `i < 4` from `XMM<i>` when it is floating-point and from the general register otherwise, so the backends load both, which is also what a variadic callee needs; arguments five and six are stack slots holding the bits. SysV AMD64 numbers integer and vector registers separately, and `AL` holds the vector count; the native ptrace call now sets `AL` (0 without floats) instead of leaving `RAX` as it was. Results come from `XMM0`, or `ST0` on `x86`.
4. Mechanisms: the Windows stubs add `movq xmm0..3, rcx/rdx/r8/r9` and `movq rax, xmm0`, or on `x86` pop `ST0` with `fstp` into `EDX:EAX`, which also empties the `x87` stack. The in-process `x86` thunk keeps the frame pointer in `EBX` (callee-saved, and not reserved on `x86` the way `ESI` is) and pops `ST0` into the frame; the `x86_64` thunks always load the vector registers, which are volatile, and return `XMM0` beside `RAX`. The ptrace backends write a copy of the saved floating-point register set: low 64 bits of each `XMM` argument register, upper half zero, and the `XSTATE_BV` SSE bit set so the kernel loads it. After the return they read `XMM0` from the thread. Every 32-bit Wine call starts on an emptied `x87` stack (abridged tag word 0), as the convention requires: a safe point in the middle of an `x87` computation would otherwise hand an `x87`-heavy callee a partly full stack (review 1 of `call-float-args`), and a value in `ST0` afterwards (tag of physical register `TOP`) is then the result; the 80-bit value is rounded to the declared type as `fstp` would in the default mode (to nearest, ties to even, subnormals, overflow to infinity, NaN kept quiet), and an empty `ST0` is `CallStatus::NoFloatResult`. The saved register set is written back on every path, as before. This replaces the last sentence of DL-014 item 2.
5. Compatibility: additive. Windows `call` and Linux `Attached::call` keep their 0.5.0 signatures and delegate to `call_typed`; `wine::CallSpec` is new in 0.5.1 and unpublished, so its `wide_arguments` field became `signature`; `wine32` builds that signature from its 0.5.0 field. `CallStatus::NoFloatResult` is a new variant of a non-exhaustive enum in both crates. Published `memdiver-call` 0.5.0 still compiles against `memdiver-call-sys` 0.5.1 on all three targets. Validation in the safe crate now also refuses a wide or floating-point register argument on `x86` before anything is attached or created; for wide arguments the mechanism used to do that after the attach.
6. Not covered: `long double`, SIMD vector types, structs by value, and variadic callees stay unsupported. A 64-bit call (native Linux, Wine 64-bit) keeps the thread's `x87` stack as it was, as before this release: 64-bit code uses `x87` only for `long double`, which this release does not pass. The 32-bit test fixture proves the emptied stack with a safe point reached with all eight `x87` registers in use and a callee that returns through `ST0`; with the stack left as it was, that callee returns 0 instead of its value.
7. Publishing: DL-014 item 7's authorization covers the 0.5.1 release, which now includes this change. Publishing follows this approved, pushed commit.

## DL-016 — structs by value and variadic functions in 0.5.2 (task `call-structs-variadic`)

1. Request: the owner asked for structs passed by value and for variadic functions. `memdiver-call` and `memdiver-call-sys` 0.5.1 are published, so this is an additive 0.5.2 release of both; the inject crates stay 0.5.0. It covers every path: native Linux (ptrace, SysV AMD64), Windows `x86_64` and `x86` (remote thread and generated stub), Wine 32- and 64-bit from native Linux, and in-process calls on all three hosts. It supersedes the sentence of DL-015 item 6 that kept structs by value and variadic callees unsupported.
2. Model: a struct type is a `StructLayout`: size 1 to 128 bytes (`MAX_STRUCT_SIZE`), a power-of-two alignment of at most 16 that divides the size, and at least one scalar field (`I8`, `I16`, `I32`, `I64`, `F32`, `F64`) at an offset inside it. The fields exist only to classify the struct for SysV AMD64; the bytes are the caller's, in the target's layout. A remote struct argument is a `StructValue` (layout and bytes) declared with `CallOptions::with_struct_arguments`, and its `u64` slot is a placeholder that must be 0. An in-process struct argument is declared with its layout and its slot holds the struct's address in the calling process. A struct return is declared with `with_struct_return` and called through `call_struct` (remote: returns the bytes; local: writes a buffer of exactly the struct's size); `call` refuses a declared struct return and `call_struct` its absence. `with_variadic(fixed)` declares the named parameters before `...`; `fixed` may not exceed the argument count and an `f32` among the variadic arguments is refused, since C promotes it to `double`. An index may be declared once and only one way (wide, floating-point or struct). A float and a struct return replace each other in the builders; the sys `Prototype` refuses both. `MAX_ARGUMENTS` stays 6.
3. Compatibility: published `memdiver-call` 0.5.1 builds `Signature` and `wine::CallSpec` with struct literals, so neither gains a field. The new declarations travel in a separate sys type, `Prototype` (private fields, builder methods), through new entry points: Windows `call_prototype`, Linux `Attached::call_prototype`, and `wine::Attached::call_prototype`, each writing a struct return into a caller buffer and returning 0 as the value. `call_typed`, `Attached::call_typed` and `wine::Attached::call` delegate to them with an empty prototype, and `CallOutcome` is unchanged. `check_prototype(Convention, …)` is new: the safe crate calls it during validation for the target's convention (SysV, Microsoft x64, `x86`), so every struct and variadic refusal happens before the per-call attach or remote thread, without a second copy of the classification in the safe crate.
4. Placement: SysV AMD64 passes a struct of up to 16 bytes whose fields are all naturally aligned in registers by eightbyte (`INTEGER` if any field in it is an integer, else `SSE`; a padding-only eightbyte takes no register), all of it or none: when the registers it needs are not all free it goes on the stack whole, and later scalars still take the remaining registers. Larger or misaligned structs are `MEMORY`: on the stack, 8-aligned (16 for an alignment of 16). `AL` is the number of vector registers used, up to 8. Returns use `RAX`/`RDX` and `XMM0`/`XMM1` by class, or a hidden pointer in `RDI`. Microsoft x64 passes a struct of 1, 2, 4 or 8 bytes as an integer of that size whatever its fields, and any other by the address of a caller copy aligned to 16; it returns 1, 2, 4 or 8 bytes in `RAX` and any other through a hidden pointer in position 0, so the arguments move up one position (a seventh position, on the stack, when there are six). `x86` copies a struct onto the stack padded to 4 bytes and returns 1, 2, 4 or 8 bytes in `EDX:EAX`, any other through a hidden pointer in the first stack slot. This is the C convention of free functions; MSVC returns a struct from a C++ member function through a hidden pointer whatever its size, which is documented: such calls pass an explicit pointer instead.
5. `x86` refusals: the toolchains this workspace targets do not agree on, or do not document the same placement for, struct arguments to `fastcall`, a struct `thiscall` `this`, struct returns from `thiscall` and `fastcall`, and a returned struct holding a single `float` or `double` (MSVC returns it in `EAX`/`EDX:EAX`, MinGW GCC in `ST0`). Those are refused (`Unsupported`) rather than guessed, as is a struct aligned to more than 8 bytes (`InvalidArgument`) and a variadic function that is not `cdecl`. Whether an `x86` struct of 1, 2, 4 or 8 bytes comes back in `EDX:EAX` follows its size, as MSVC decides it; MinGW GCC also looks at the field types and returns some of them in memory (an array field of 3 or 6 bytes, for example), which a layout of scalar fields cannot express. That case is documented as unsupported (review 1 of `call-structs-variadic`, MINOR).
6. Mechanisms: the ptrace frames place the stack arguments above the return address, then (Wine 64-bit) the struct copies and the struct return buffer, each 16-byte aligned; the hidden pointer and copy addresses are patched in once the frame address is known (`set_hidden`, `bind`). A struct return comes from the saved registers (`RAX`, `RDX`, `XMM0`, `XMM1`, or `EAX`/`EDX`) or is read from the buffer after the return breakpoint. The Windows data page holds the 16-byte result block, the copies and the return buffer, written before the thread starts; the `x86_64` stub stores a seventh position at `[rsp+0x30]` (its existing `0x38` reservation already had the room), and the `x86` stub uses 32-bit immediates and displacements past 127 bytes. A call whose stub or data would not fit one page is refused before the thread starts. The in-process thunks keep their no-allocation property with fixed-size frames on the calling thread's stack: up to 193 `x86` stack slots, 102 SysV stack eightbytes, and on Windows `x86_64` a 768-byte copy area; each has a 128-byte, 16-aligned return buffer. The SysV thunk now pushes any number of stack eightbytes and loads `XMM0`-`XMM7`.
7. Verification: unit tests cover the classification, every placement above and the refusals; the end-to-end fixture adds a five-struct call that touches every class, a register-exhaustion spill, struct returns of 8 (`RAX`/`EDX:EAX`, and two floats in `XMM0` on SysV), 12, 16 (`XMM0` + `RAX` on SysV) and 40 bytes, an `x86` `stdcall` call with a struct argument and a hidden pointer, and a variadic `sprintf` with doubles from the target's C library, on every path. Wine proves the mechanism; it does not prove MSVC-built callees, which the refusals in item 5 are for.
8. Not covered: `long double`, SIMD vector types and structs containing them, structs over 128 bytes, and C++ classes that are not trivially copyable (passed by reference in practice). A 64-bit call keeps the thread's `x87` stack as before.
9. Publishing: not authorized. DL-014 item 7 and DL-015 item 7 covered 0.5.1 only; the owner publishes 0.5.2 (AGENTS.md).

## DL-017 — memdiver 0.6 / windows-sys 0.101 / hookrys 0.3 upgrade and the 0.6.0 releases (task `call-release-0-6-0`)

1. `memdiver` 0.6.0 (`memdiver`, `memdiver-image`, etc., using `windows-sys` 0.101 and keeping MSRV 1.92) and `hookrys` 0.3.0 (`hookrys-plan` 0.2.0, `hookrys` 0.3.0) were published to crates.io on 2026-12-09. The owner chose a cascade release so no process links two `memdiver` or `windows-sys` copies: `memdiver` 0.6.0, `hookrys` 0.3.0, then this workspace.
2. All four published crates (`memdiver-call-sys`, `memdiver-call`, `memdiver-inject-sys`, `memdiver-inject`) align on `[workspace.package] version = "0.6.0"` with `memdiver = "0.6"`, `memdiver-image = "0.6"`, and `windows-sys = "0.101"`; `memdiver-call` and `memdiver-call-sys` return to `version.workspace = true`. Because the 0.5.2 structs-by-value and variadic release (DL-016, commit `0c1a0bf`) was never published to crates.io, its additions ship in `memdiver-call` and `memdiver-call-sys` 0.6.0 and its changelog entries are folded into `0.6.0`. No `[patch]` is committed, and `Cargo.lock` resolves single copies of `memdiver 0.6.0`, `memdiver-image 0.6.0`, `windows-sys 0.101.0`, `hookrys-plan 0.2.0`, and `hookrys 0.3.0`.
3. No library source changes were needed for `memdiver` 0.6 or `windows-sys` 0.101, and the MSRV remains Rust 1.92. `memdiver-call-tests` upgrades its optional `hookrys` dependency from `"0.2"` to `"0.3"` and its optional `windows-sys` to `"0.101"`, and explicitly declares `"Win32_System_Kernel"` (needed by `AddVectoredExceptionHandler` and `EXCEPTION_POINTERS` in `memdiver-call-wine-exc-fixture`) instead of relying on transitive unification through `memdiver`.
4. Verification covers `just ci`, `just wine-test`, all three opt-in Wine suites (`memdiver-call-tests` `wine32` and `wine64`, `memdiver-inject-tests` `wine32`), per-crate `cargo check -p <crate> --all-targets` on `x86_64-pc-windows-gnu` and `i686-pc-windows-gnu` for all four published crates, `cargo +1.92.0 check --workspace --all-targets` on Linux and both Windows targets, `cargo package --list` for all four crates, and `cargo publish --workspace --dry-run`.
5. Publishing: DL-002 and `AGENTS.md` say the owner publishes. For this 0.6.0 cascade the owner explicitly authorized the agent on 2026-12-09 to commit, push `main`, and publish all four `0.6.0` crates in dependency order (`memdiver-call-sys`, `memdiver-call`, `memdiver-inject-sys`, `memdiver-inject`) after the approved commit. The authorization covers this release only; DL-002's standing rule is unchanged.
6. Owner follow-up: DL-013 item 6 (moving `.github/workflows/ci.yml`'s MSRV job from Rust 1.85 to 1.92) remains open with the owner.
