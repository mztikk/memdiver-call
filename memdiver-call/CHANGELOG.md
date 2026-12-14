# Changelog

All notable changes to `memdiver-call` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.1] - 2026-12-14

### Changed

- Raise the `memdiver` dependency floor from 0.6.0 to 0.6.1, whose
  `memdiver-core` uses `wide` 1.8 for masked pattern matching and UTF-16
  terminator searches. No source changes were needed; the public API and the
  MSRV (Rust 1.92) are unchanged.
- Requires `memdiver-call-sys` 0.6.1.

## [0.6.0] - 2026-12-09

The previously unpublished 0.5.2 structs-by-value and variadic changes ship in
this release alongside the `memdiver` 0.6 dependency upgrade.

### Added

- Structs passed by value on every target: `CallOptions::
  with_struct_arguments` (with the `struct_arguments` getter) and the
  re-exported `StructLayout`, `StructValue`, `Scalar`, `LayoutError` and
  `MAX_STRUCT_SIZE`. A layout gives the size (1 to 128 bytes), the alignment
  and the scalar field at each offset; the value carries the bytes. The
  argument's `u64` slot is a placeholder and must be 0. SysV AMD64 classifies
  structs of up to 16 bytes by eightbyte into integer and vector registers
  and passes larger ones, or ones whose registers have run out, on the stack;
  Microsoft x64 passes structs of 1, 2, 4 or 8 bytes as integers and others
  by the address of a 16-byte aligned copy; `x86` copies them onto the stack.
- Structs returned by value: `CallOptions::with_struct_return` (with the
  `struct_return` getter) and `RemoteCaller::call_struct`, which returns the
  struct's bytes. The struct comes back in `RAX`/`RDX`/`XMM0`/`XMM1` (SysV, up
  to 16 bytes), `RAX` (Microsoft x64) or `EDX:EAX` (`x86`) for 1, 2, 4 or 8
  bytes, and otherwise through a hidden pointer to a buffer the backend
  provides. `call` refuses a declared struct return and `call_struct` its
  absence.
- Variadic functions: `CallOptions::with_variadic` (with the `variadic`
  getter) declares the named parameters before the `...`. An `f32` among the
  variadic arguments is refused, since C promotes it to `double`; on `x86` the
  function must be `cdecl`.
- `local::LocalFunction::with_struct_arguments`, `with_struct_return`,
  `with_variadic` and the `unsafe` `call_struct`: the same for in-process
  calls. A struct argument's slot holds the address of the struct in the
  calling process; calls still allocate nothing.

### Changed

- Upgrade the public `memdiver` dependency from 0.5 to 0.6.0. `memdiver-call`
  re-exports `memdiver::Address` and `memdiver::Process`, so downstream crates
  must also move to `memdiver` 0.6. No source changes were needed for the
  upgrade; the MSRV remains Rust 1.92.
- On `x86`, what MSVC and MinGW place differently is refused before the
  call: struct arguments to `fastcall`, a struct `thiscall` `this`, struct
  returns from `thiscall` and `fastcall`, a returned struct holding a single
  `float` or `double`, and a struct aligned to more than 8 bytes.
- Every declaration is now also checked by `memdiver_call_sys::
  check_prototype` during validation, before the per-call attach or remote
  thread.
- A native Linux call and a SysV in-process call load all eight vector
  argument registers (`XMM0`-`XMM7`), which struct arguments can need.
- `with_float_return` and `with_struct_return` replace each other.
- Requires `memdiver-call-sys` 0.6.0.

## [0.5.1] - 2026-12-07

### Added

- `memdiver_call::local`: in-process calls. `LocalFunction::<N>` prepares a
  function of the calling process (non-null, in an executable region, a
  convention the platform has) with an argument count checked at compile
  time; its `unsafe` `call` runs it on the calling thread without allocating.
  Windows `x86` offers `cdecl`, `stdcall`, `thiscall` and `fastcall` with
  64-bit stack arguments (`with_wide_arguments`) and an `EDX:EAX` result;
  Windows and Linux `x86_64` offer the platform convention. `LocalError`
  converts into `Error`.
- `RemoteCaller::open_wine64` / `new_wine64` and `TargetKind::Wine64`: calls
  from a native Linux `x86_64` caller into a 64-bit Windows PE under Wine with
  the Microsoft x64 convention (`RCX`/`RDX`/`R8`/`R9`, a zeroed 32-byte
  shadow space, arguments five and six on the stack, `RAX` result). A safe
  point, and a stop used without one, must lie inside a mapped 64-bit PE
  image; anything else is refused before the thread is redirected.
- `float` and `double` arguments and return values on every target:
  `CallOptions::with_float_arguments` / `with_float_return` (with the
  `float_arguments` / `float_return` getters), `LocalFunction::
  with_float_arguments` / `with_float_return`, and the `Float` type. Values
  travel as their IEEE 754 bits in the `u64` slots; an `f32` result comes back
  in the low 32 bits. `x86` places floating-point arguments on the stack and
  reads the result from `ST0`; Microsoft x64 loads arguments 0-3 into both
  the general and the vector register of their position; SysV AMD64 assigns
  integer and vector registers separately with `AL` set to the vector count.
  An `f32` value wider than 32 bits, a floating-point `thiscall` `this`, and an
  index declared both 64-bit and floating-point are refused before the call.
- `CallStatus::NoFloatResult`: a 32-bit Wine call declared a floating-point
  return, but the function left no value in `ST0`.
- `TargetKind::is_wine` and `From<CallAbi>` for `memdiver_call_sys::Abi`.

### Changed

- `open_wine` / `new_wine` keep their 0.5.0 contract (32-bit targets only);
  a 64-bit PE is now refused with a pointer to `open_wine64`.
- A wide `thiscall` `this` or `fastcall` register argument on a 32-bit target
  is now refused during validation, before the per-call attach or remote
  thread, instead of by the mechanism after it.
- A native Linux call sets `AL` to the number of vector registers used (0
  without floating-point arguments), as a variadic SysV callee requires.
- A 32-bit Wine call starts on an empty `x87` stack, as the convention
  requires, even when the safe point is in the middle of an `x87`
  computation; the thread's own `x87` stack is restored afterwards.
- Requires `memdiver-call-sys` 0.5.1.

## [0.5.0] - 2026-12-06

### Changed

- Upgrade the public `memdiver` dependency from 0.4 to 0.5.0. `memdiver-call`
  re-exports `memdiver::Address` and `memdiver::Process`, so downstream crates
  must also move to `memdiver` 0.5. The only source change is one nested `if`
  in `RemoteCaller::call` written as a let-chain, which clippy requires at the
  new MSRV; behaviour and the rest of the public API are identical to 0.4.0.
- The MSRV is now Rust 1.92, which `memdiver` 0.5 requires.

## [0.4.0] - 2026-11-29

### Changed

- Upgrade the public `memdiver` dependency from 0.3 to 0.4.0. `memdiver-call`
  re-exports `memdiver::Address` and `memdiver::Process`, so downstream crates
  (Runeforge) must also move to `memdiver` 0.4. No source changes were needed:
  the crate uses only the stable `Process`, `Address`, `RegionMap`,
  `PointerWidth`, and opaque `Error`/`OsError` facade, which is unchanged in
  0.4. The public API is otherwise identical to 0.3.0.

## [0.3.0] - 2026-11-09

### Changed

- Upgrade the public `memdiver` dependency from 0.2 to 0.3.0. `memdiver-call`
  re-exports `memdiver::Address` and `memdiver::Process`, so downstream crates
  must also use `memdiver` 0.3. The richer error context added in 0.3 (`pid`,
  address, length, and operating-system sources) is preserved unchanged in
  `Error::Open` and `Error::Memory` sources.

### Fixed

- Preserve the documented `Error::TargetExited` result when the memory handle
  cannot be opened because the process is gone. `memdiver` 0.3 reports a missing
  PID as `ProcessNotFound` and a terminated process as `ProcessExited`; both were
  previously folded into `Error::Open`. The public API and call mechanism are
  otherwise unchanged.

## [0.2.0] - 2026-11-09

### Fixed

- Size the saved xstate from the kernel instead of a fixed 4 KiB buffer; on
  AMX-class CPUs the previous buffer was truncated and restoring it failed.
- Disambiguate early return-breakpoint hits with the stack pointer and the
  resume flag, so calling the function the thread is executing returns its
  result instead of a stale register.
- Check the safe-point deadline on every iteration, bound forwarded stops and
  the post-timeout interrupt wait, classify job-control stops, preserve a
  pending signal when detaching after a failure, and stop treating `ESRCH`
  from `PTRACE_DETACH` as "already detached".
- Restore the saved debug registers from the attach guard on unwind;
  `CallOutcome` is now `must_use`.
- Report a Windows leak before closing the thread handle so a close failure
  cannot mask an abandoned allocation.
- Zero `AL` in the x64 stub for variadic callees and carry the indirect target
  in `R11`.
- Correct the documented error sets, narrow-return contract, and native
  Linux/Wine limitations.

### Changed

- Use one region-map snapshot per call instead of up to five `region_at`
  calls, and require the call frame to be in the interrupted stack region.
- One `Abi` enum in `memdiver-call-sys`; `windows::Abi` and `wine32::WineAbi`
  are merged into it. `memdiver-call-sys::CallStatus` is non-exhaustive, and
  the always-true `is_supported` helper was removed. This is the
  `memdiver-call-sys` 0.2 API.
- Re-export `Address` and `Process` from `memdiver-call`; add
  `RemoteCaller::wine_module_base`; the attach guard is panic-safe.

### Removed

- `memdiver_call_sys::is_supported` (it was always true where the crate
  compiles).

## [0.1.1] - 2026-11-09

### Changed

- Documentation-only release: the README now records the crates.io release,
  adds install and documentation links, and no longer claims the crate is
  unpublished. No API or behaviour changes.

## [0.1.0] - 2026-11-08

### Added

- `RemoteCaller::open(pid)` and `RemoteCaller::new(Process)` with the documented
  pinning protocols (execution resource first, or double-liveness checks around
  the execution resource) and a writable-handle check.
- `RemoteCaller::call` and `RemoteCaller::call_export` for up to six
  integer/pointer arguments and one `u64` result.
- Linux `x86_64` backend: `PTRACE_SEIZE`/`PTRACE_INTERRUPT`, red-zone-safe call
  frame, hardware execution breakpoint, full GP/FP/XSTATE and debug-register
  save/restore, `DR6` acknowledgement before `DR7` restore, `orig_rax`
  invalidation, signal forwarding, CET SHSTK refusal, and detach on every path.
- Windows `x86_64` and `x86` backend: generated stubs, separate RW stub and
  result allocations, W^X protection transitions, `CreateRemoteThread`, thread
  exit-code and completion-flag checks, CFG-friendly direct calls when in range,
  and leak reporting when the thread cannot be proven stopped.
- Native Linux `x86_64` → 32-bit Windows PE under Wine:
  `RemoteCaller::open_wine`/`new_wine`, a native `ptrace` backend in 32-bit
  compatibility mode, the Windows `x86` calling conventions, `EDX:EAX`
  results, hardware-breakpoint safe points (`with_safe_point`,
  `with_safe_point_timeout`, `Error::SafePointTimeout`), and 64-bit stack
  arguments (`CallOptions::with_wide_arguments`, two dwords low-first).
- 64-bit stack arguments on native Windows `x86` through the generated stub;
  the shared x86 layout rejects 64-bit register arguments.
- `CallAbi` (`Auto`, `Cdecl`, `Stdcall`, `Thiscall`, `Fastcall`) and
  `CallOptions` with ABI, Linux main-thread selection, and Wine safe points.
- Structured `Error` with `Open`, `ReadOnly`, `TargetExited`, `Unsupported`,
  `InvalidAddress`, `InvalidArgument`, `Platform`, `Memory`,
  `ExportNotFound`, `CallFailed`, `Cleanup`, `Leaked`, and `Poisoned`.
- `memdiver-call-tests` fixture and end-to-end tests for both platforms,
  including pointer arguments, export resolution, data-export rejection,
  target exit during a call, serialized concurrent calls, the blocked-in-`read`
  Linux path, and a `Send + Sync` assertion.
- Unit tests for the Windows stub bytes (x64 and x86, all conventions), Linux
  frame layout, debug-register selection, and error composition.
- README, rustdoc, dual MIT/Apache-2.0 licenses, and CI for Linux, native
  Windows, Wine cross-tests, and MSRV.

### Known limitations

- No timeout, cancellation, asynchronous calls, or thread hijacking.
- Linux CET shadow stack targets are refused.
- No ARM64, Linux `x86`, cross-bitness, or WOW64 support.
- No floating-point/SIMD/struct/variadic arguments and no general remote
  allocation.
- Native-Linux-to-Wine calls do not support `call_export` (PE exports are
  unavailable to `memdiver` on Linux) and only support the main thread; a safe
  point is required whenever the thread is not stopped in 32-bit code.
- 64-bit arguments are supported only in stack positions; the `thiscall`
  `this` and the two `fastcall` register arguments must be 32-bit.
- Native Windows CFG/CET behaviour is not verified by this release's local
  tests; native Windows CI is configured for it.
