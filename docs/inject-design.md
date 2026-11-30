# memdiver-inject design

Task: `inj-i1-design` (I1). Contract: `docs/extraction/extraction-plan-v2.md`
section 6 (decision 8), skill `memdiver-inject-development`. Parity inventory:
`reports/inj-i1-design/parity.md` (the source of truth for what survives from
Grimoire's injector; this document does not repeat it).

## 1. Role

`memdiver-inject` is the single home of PE manual mapping and DLL injection
mechanics: given a target process (a `memdiver::Process`) and a DLL path, load
it with the Windows loader (`LoadLibrary`) or map it explicitly (`ManualMap`),
executing through a remote thread or a hijacked thread. It owns mechanism and
failure semantics, never game knowledge: the caller decides which process and
which DLL. It is dual-use by nature (same as `memdiver-call`): legitimate for
modding and research; the OS permission model is the only access boundary.

## 2. Crate split

```
memdiver-inject      safe API, #![forbid(unsafe_code)]
                     validation, mapping core (pure, host-testable),
                     import work lists, options, typed errors, orchestration
memdiver-inject-sys  unsafe mechanism (all FFI, // SAFETY: comments)
                     CreateRemoteThread execution, i686 hijack + trampoline,
                     local-loader helpers (LoadLibraryW/GetProcAddress/
                     GetModuleHandleExW/GetModuleFileNameW), file identity
                     (GetFileInformationByHandle), FlushInstructionCache
memdiver-inject-tests  fixtures and end-to-end tests (created in I4)
```

Built on (never re-implemented): `memdiver` 0.4 (`Process` read/write/
`write_code`, `allocate`/`Allocation`/`free`, `protect`, `regions`/
`region_map`, `modules`/`module_map`), `memdiver-image` (PE32/PE32+ parsing:
sections, directories, machine, image base), `memdiver-call` (calling into the
target where a plain remote call is enough — used by the I5 stretch path).
`memdiver-call-sys` is not used directly. See `docs/extraction/LIBRARY_GAPS.md`
for what memdiver does not provide (GAPS-001 instruction-cache flush,
GAPS-002 wine32 safe-point selection, GAPS-003 preferred-base allocation,
GAPS-004 file identity).

## 3. Public API sketch

```rust
/// How the DLL becomes resident in the target.
#[non_exhaustive]
pub enum Method {
    /// Remote `LoadLibraryW` of the DLL path written into the target (default).
    LoadLibrary,
    /// Explicit PE mapping: headers/sections, relocations, imports, TLS,
    /// entry stub, section protections.
    ManualMap,
}

/// How code is executed in the target.
#[non_exhaustive]
pub enum Execution {
    /// A new remote thread running the entry point (default).
    RemoteThread,
    /// An existing thread redirected through a context-restoring trampoline.
    /// i686 targets only; rejected as `Unsupported` on x64 before any touch.
    HijackThread,
}

/// Manual-map tuning. Defaults match the Grimoire injector exactly.
#[non_exhaustive]
pub struct ManualMapOptions { /* private fields; builder methods */
    // max_image_bytes: usize = 256 MiB (the source's MAX_IMAGE_BYTES budget)
}

/// Injection options (non_exhaustive; builder).
#[non_exhaustive]
pub struct InjectOptions { /* private fields */
    // load_timeout: Duration = 15 s (LOAD_TIMEOUT_MS, shared by both
    //   execution methods' completion waits)
    // manual_map: ManualMapOptions
}

/// Successful injection outcome (the source `Report` success shape).
#[derive(Clone, Debug)]
pub struct InjectReport {
    pub target_pid: u32,
    /// Remote base as a full-width address for `Injected`, `None` for
    /// `AlreadyLoaded` (the shim renders JSON `null` exactly like the
    /// source's `Report::module`). On PE32/i386 the base is formatted
    /// `0x{base:08x}` exactly like the source's report; on PE32+/x64 the
    /// report format is `0x{base:016x}` (extension; the source had no x64
    /// path). Never truncated to 32 bits.
    pub module: Option<u64>,
    pub status: InjectStatus, // Injected { method, execution } | AlreadyLoaded
}

/// The target process plus validated options.
pub struct Injector { /* process: Process, ... */ }

impl Injector {
    /// Opens the target like `memdiver::Process::open` (writable handle).
    pub fn open(pid: u32) -> Result<Self, InjectError>;
    /// Adopts an existing writable `Process`.
    pub fn new(process: Process) -> Result<Self, InjectError>;
    pub fn process(&self) -> &Process;

    /// Full injection with the source's pre-check order: is the DLL already
    /// loaded (module scan + file identity)? does a previous manual map of
    /// this image exist? then method dispatch. `AlreadyLoaded` short-circuits.
    pub fn inject(
        &self,
        dll: &Path,
        method: Method,
        execution: Execution,
        options: &InjectOptions,
    ) -> Result<InjectReport, InjectError>;

    /// `mapping_exists` heuristic (PE identity + first-section bytes scan of
    /// committed private allocation-base regions).
    pub fn mapping_exists(&self, dll: &Path) -> Result<bool, InjectError>;

    /// Whether a module that is the same file as `dll` is loaded
    /// (`same_file`: normalised path, then file identity).
    pub fn is_loaded(&self, dll: &Path) -> Result<bool, InjectError>;
}

/// Stable error surface. `code()` returns the source's stable code strings
/// (reports/inj-i1-design/parity.md section 5) so consumers' reporting keeps
/// working; `Display` keeps the OS codes and context; sources are preserved.
#[non_exhaustive]
pub enum InjectError {
    Io { path: PathBuf, source: std::io::Error },       // manual_read
    ImageTooLarge,                                      // manual_image_too_large
    Pe(memdiver::image::PeError),                       // manual_pe
    Rejected { code: &'static str, reason: String },    // the MappedImage and
        // import/TLS rejections ("not a DLL", "delay imports are
        // unsupported", "unsupported relocation type N", ...) with unchanged
        // messages
    Unsupported { operation: &'static str, reason: &'static str }, // e.g.
        // HijackThread on x64
    Memory(memdiver::Error),                            // remote alloc/write/
        // protect/free, read-back verify (manual_write_mismatch and friends)
    Execution(ExecutionError),                          // remote_thread_*,
        // hijack_* (keeps argument_in_use / allocation-kept semantics)
    Entry { stage: u8 },                                // manual_entry_failed,
        // enriched with the entry stage like the source
    Platform { operation: &'static str, code: u32 },    // raw Win32 codes
}
```

Notes:
* Error construction is exhaustive over the source's failure taxonomy; the
  variant names above are indicative, the *code strings and messages* in
  parity.md section 5 are the contract.
* `Injector::inject` performs no logging and no printing (library rule).
* The `keep`-on-ambiguous-failure discipline is expressed in the error docs:
  where the source left remote memory allocated (remote thread may still run,
  hijack timed out, entry failed after mapping), the error says so explicitly
  (`ExecutionError` carries `argument_in_use` / `allocations_kept`).
* Address widths (review MAJOR 1): the source truncates addresses to `u32`
  (`base as usize as u32`, module bases, import verification). On the PE32
  path this arithmetic is preserved exactly; on PE32+/x64 every address,
  module base and comparison uses full-width `memdiver::Address`/`u64`.
  Concretely: `InjectReport.module` is `u64` (above);
  `verify_procedure` compares local and remote module bases at full width
  (the i386 truncation could falsely equate different bases on x64);
  module tables carry `Address` bases. The x64 `LoadLibrary` result is NOT
  read from the remote thread's exit code alone — `CreateRemoteThread`'s
  `GetExitCodeThread` returns a `DWORD` and would truncate the `HMODULE`.
  Instead the x64 path derives the module base by looking the loaded module
  up in the target through `memdiver` (`Process::modules()` + `same_file`);
  the DWORD is kept as a secondary signal. Full failure matrix: zero DWORD
  plus a failed lookup reports `load_library_failed` exactly like the source's
  `exit_code == 0` check; a **nonzero DWORD with a failed lookup** also
  reports `load_library_failed` (message: the loader reported success but the
  module could not be located; the lookup failure is the source chain) — the
  injection is never reported as `Injected` without a verified base; a **zero
  DWORD with a successful lookup** (a module base with low 32 bits clear)
  yields `Injected` with the verified base — the verified lookup is
  authoritative and the truncated DWORD never overrides it (the source could
  not express this case and would have reported `load_library_failed`; the
  x64 extension is strictly more accurate and drops no failure).

## 4. Mapping core (I2) and mechanism (I3)

The pure mapping core is host-testable with no target: parse (`memdiver-image`),
validate (parity.md 4.1 rejections), build the in-memory image (headers,
sections, zero fill), apply relocations for a chosen base (ABSOLUTE/HIGHLOW,
and DIR64 for PE32+ only), compute import work lists (descriptor/thunk walk
with the source's bounds and limits), TLS extraction (32-bit and PE32+
directories), entry-stub bytes (i686, byte-identical; x64 new), and the
section-protection mapping table. I3 adds the remote half over memdiver
allocations, the import resolver with the local-load + verify-procedure
pipeline, both execution methods in `memdiver-inject-sys`, and cleanup guards.

### PE32+ (x64) decision

Required by I4 (end-to-end manual map on `x86_64-pc-windows-gnu`), so the
mapping core supports PE32+ **additively**: x64 images accept relocation type
10 (DIR64) in addition to 0/3; HIGHLOW (3) remains valid only for 32-bit
images and DIR64 only for 64-bit images, so no rejection is weakened (an
unknown type is still `unsupported relocation type N`; type 3 in an x64 image
and type 10 in an x86 image are still rejected). The TLS directory check uses
the 24-byte PE32 or 40-byte PE32+ form per machine. Everything else (not a
DLL, exception directory, delay imports, budget, header extent, section
bounds, missing relocations) is bitness-independent and unchanged. Grimoire's
PE32-only need is unaffected (its images exercise the PE32 path).

Bitness-dependent address handling (review MAJOR 1) is part of this decision:
the `u32` truncations of the source (`remote_base as u32`, `ModuleInfo.base`,
`verify_procedure`'s `module`/`address`/`base` arithmetic, the `0x%08x`
report format) apply to the PE32 path only and are preserved exactly there;
the PE32+ path uses full-width `u64`/`Address` values and comparisons
(never narrower), and reports `0x{base:016x}`. See section 3 for the x64
LoadLibrary base determination.

## 5. Threat and failure analysis

What the library can do to the target: allocate memory, write it, change page
protections, create a thread or redirect one, and run a DLL's entry point.
Nothing validates what the DLL *does*. Failure classes and their guarantees:

| Failure | Target state | Guarantee |
|---|---|---|
| Validation/rejection (parity 4.1-4.3) | untouched | all rejections happen before the first target allocation or write |
| Remote allocation fails | untouched | `manual_image_alloc`. Note (review MAJOR 2, GAPS-003): memdiver 0.4 has no preferred/exact-base allocation, so the library allocates at an OS-chosen base and applies relocations for that delta; the source's preferred-base attempt is dropped with reason (parity 4.5). Relocation-less images were never loadable by the source's manual map (its preserved base-0 validation pass rejects them whenever the image base is nonzero); the dropped attempt only removes the delta-0 fast path, so relocation entries that would have been left as loaded are now applied and can fail-closed with `relocated address exceeds the 32-bit image range`. |
| Write read-back mismatch | freed | fail closed before any execution; `manual_write_mismatch`/`hijack_write_mismatch` |
| Protection change fails mid-image | partially protected image, freed | error; the allocation guard frees the image |
| `FlushInstructionCache` fails | mapped, freed | `manual_cache_flush` |
| Import resolution fails (missing export, base mismatch, module gone) | image allocated, freed | `manual_import` with the source's per-case codes |
| TLS setup fails (no index slot, `TlsAlloc` missing/returns -1) | image allocated, freed | `manual_tls` |
| Remote thread wait timeout (15 s default) | **may be corrupted**: the remote thread may still be running the entry stub | error `remote_thread_timeout`; argument memory deliberately kept (`argument_in_use`); nothing freed under a possibly running thread |
| Hijack timeout / thread exit / confirm timeout | **may be corrupted**: the hijacked thread is resumed inside the stub or dead | error with `allocations_kept`; trampoline allocation retained (confirm timeout keeps it by design) |
| Entry returns FALSE (DllMain failed) | image mapped, initialized=false | `manual_entry_failed`; allocations kept (post-mortem inspection) |
| Crash inside the target during the call | target dead | surfaced as execution/memory errors with OS codes; no retry |

What is retried (all from the source): hijack completion is polled at 10 ms
until the shared `load_timeout`; `confirm_trampoline_returned` polls up to
1000 x 1 ms. The module snapshot `ERROR_BAD_LENGTH` retry (up to 5) is now
memdiver's implementation detail (parity section 2), not a library retry.
The source's allocation fallback from the preferred base to any base is NOT
retried here: memdiver allocates once at an OS-chosen base (GAPS-003; the
dropped preferred-base attempt is source behaviour listed in parity 4.5).
Nothing else is retried — in particular a failed import or a failed entry is
never retried, and the library never kills or suspends anything it did not
create (the hijack's suspend/resume pairs are balanced by guards).

Cleanup discipline: RAII guards free every allocation on every path unless the
remote thread may still be executing it; those keeps are part of the error, not
silent leaks (source behaviour, parity section 7).

### 5.1 Dependency note (recorded for the inj-i3 review)

`windows-sys` in `memdiver-inject-sys` is the workspace's established Win32
binding dependency (`memdiver-call-sys` precedent): a bindings crate for the
thread-control, local-loader, file-identity and `VirtualQueryEx` calls, not a
memory, process or module wrapper. All remote memory work goes through
`memdiver`; the allowlist for that work stays `memdiver` + `memdiver-image`.

## 6. Wine specifics

* Today the injection runs as an **i686 Windows exe inside the target's Wine
  prefix** (grimoire-loader drives it through umu-run/Proton). The library
  must therefore be fully functional when compiled as `i686-pc-windows-gnu`
  Windows code running inside the prefix: that is the primary configuration,
  exercised by I4's i686 end-to-end suite. The x86_64 Windows configuration is
  also supported (LoadLibrary and ManualMap; HijackThread is i686-only).
* The hijack thread selection takes the **first** thread of the process
  because Wine's internal worker threads can already own loader or
  synchronisation locks needed by `LoadLibraryW` (source comment; kept).
* Wine shares the Unix and Windows PID in the normal case (relevant to
  Grimoire's target selection, which stays in Grimoire).
* The source calls `FlushInstructionCache` explicitly after writing code;
  memdiver deliberately does not provide a flush (x86 cache coherence note in
  its docs), so `memdiver-inject-sys` calls it directly and records the gap in
  `docs/extraction/LIBRARY_GAPS.md`.
* `LoadLibraryW` inside the prefix loads from the Wine filesystem view; paths
  are converted by the caller (Grimoire's `wine_path`) — the library receives
  the Windows-side path string it writes into the target, exactly like the
  helper did.

## 7. Go/no-go on the I5 stretch (native Linux -> Wine)

**Go, with a narrow scope and hard stop conditions.**

Feasibility from existing primitives (verified against memdiver 0.4 and
memdiver-call 0.4 APIs; corrected after review):
* target-side function addresses: `call_export` is `Unsupported` on the
  wine32 path (memdiver-call's own docs: "PE exports cannot be resolved from a
  native Linux caller; pass the function address"). The library therefore
  resolves PE export addresses **in the target itself**: locate the module in
  the target (`Process::modules()`), parse its file with `memdiver-image`
  exports (RVA + remote base; forwarded exports are followed through the
  target's module list), and pass the resulting address to
  `RemoteCaller::call` — the mechanism the I5 description names ("remote
  allocation by calling `VirtualAlloc` in the target through
  `RemoteCaller::open_wine`"). This resolution step is part of the I5 scope;
  an unresolvable forwarder chain is a stop condition (GAPS entry + report);
* remote allocation/protection/flush: call `VirtualAlloc`/`VirtualProtect`/
  `FlushInstructionCache` at the resolved addresses through
  `memdiver_call::RemoteCaller::open_wine(..).call(..)` — primitive present;
* memory writes/reads: `memdiver::Process` over `/proc/<pid>/mem` — present;
* execution of the LoadLibrary call and of the manual-map entry stub: the
  wine32 call mechanism (`CallOptions::with_abi(Cdecl/Stdcall)`, 32-bit
  integer args/return) — present;
* module enumeration for import verification: `Process::modules()` — present;
  note that the source's import *resolution* strategy (load the dependency
  locally and verify base equality) cannot work without a local Windows
  loader, so the I5 path resolves imports by **remote export resolution**
  (dependency file parsed with `memdiver-image` + its base in the target,
  forwarders followed), keeping the "resolved address must lie inside the
  remote module" containment check. This adaptation is listed in the I5 scope
  below.

Scope (what I5 will and will not do):
* LoadLibrary and ManualMap into a 32-bit Windows PE under Wine, from a native
  Linux caller, in tests against fixture processes only;
* execution via the memdiver-call wine32 mechanism only (this is the
  `RemoteThread` equivalent). `HijackThread` is **out of scope** on this path
  (it needs `Get/SetThreadContext` on the target thread, which memdiver-call
  does not expose);
* a **caller-supplied safe point** is required for reliable calls (memdiver-call
  semantics: without one, a call only proceeds if the thread is already stopped
  in 32-bit mode). The library API takes the safe point like `CallOptions`
  does; the test fixture exports one. Automatic "thread-safe safe-point
  selection" does not exist in memdiver-call and is not attempted;
* import resolution uses remote export resolution (above) instead of the
  source's local-load + verify-procedure pipeline; the containment invariant
  survives, the base-equality check has no local side to compare and becomes
  the RVA-plus-remote-base computation.

Hard stop conditions (per the skill): if implementation needs a primitive
memdiver-call lacks (for example automatic safe-point selection, an x64 Wine
path, or thread-context access), the item stops there, is written to
`docs/extraction/LIBRARY_GAPS.md`, and is reported to the owner; memdiver-call's
call mechanism is not extended without an owner decision.

Risk accepted: every remote call on this path is a thread redirect with the
wine32 mechanism's own timeout/failure semantics; a multi-call sequence
(alloc -> write -> protect -> call) is not atomic, so a mid-sequence failure
leaves allocations that I5's cleanup guards free where safe. This is weaker
than the in-prefix path (which has direct handle rights) and is documented as
such.

## 8. Deliverable mapping

| Phase | Content |
|---|---|
| I2 | mapping core (pure) + ported pure tests + PE32+ decision + x64 stub bytes |
| I3 | memdiver-inject-sys (remote thread, hijack, local loader, file identity, flush) + safe orchestration (LoadLibrary, ManualMap remote half, import resolver, guards, `mapping_exists`) + ported execution tests |
| I4 | memdiver-inject-tests: i686 + x86_64 fixture DLLs (marker export, DllMain/TLS work), fixture host process, end-to-end under Wine: LoadLibrary and ManualMap with imports and relocations plus failure injection (remote allocation fails, import missing, protection change fails) proving no unreported remote leaks, double-injection `mapping_exists`. Execution matrix per DL-004: both execution methods on i686; on x86_64 `RemoteThread` plus the documented `HijackThread` rejection |
| I5 | (stretch, go above) native Linux -> Wine injection path |
| I6 | README matrix, rustdoc, CHANGELOG, `cargo package --list`, list of what Grimoire's migration will call |
