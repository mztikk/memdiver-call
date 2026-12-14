# Changelog

All notable changes to `memdiver-call-sys` are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.1] - 2026-12-14

### Changed

- Raise the `memdiver` dependency floor from 0.6.0 to 0.6.1. No source changes
  were needed; the public API and the MSRV (Rust 1.92) are unchanged.

## [0.6.0] - 2026-12-09

The previously unpublished 0.5.2 structs-by-value and variadic changes ship in
this release alongside the `memdiver` 0.6 and `windows-sys` 0.101 dependency
upgrades.

### Added

- `StructLayout`, `StructValue`, `Scalar`, `LayoutError` and
  `MAX_STRUCT_SIZE`: struct types of up to 128 bytes described by size,
  alignment and scalar fields, with the SysV AMD64 eightbyte classification.
- `Prototype`: struct arguments with their values, a struct return and a
  variadic parameter count, taken by the new entry points `call_prototype`
  (Windows), `Attached::call_prototype` (native Linux) and `wine::Attached::
  call_prototype`, which write a struct return into a caller buffer. The 0.5.1
  entry points (`call_typed`, `Attached::call_typed`, `wine::Attached::call`)
  delegate to them with an empty prototype; `Signature` and `wine::CallSpec`
  are unchanged.
- `check_prototype` and `Convention`: check a request against `x86`,
  Microsoft x64 or SysV AMD64 placement without touching a process.
- `local::LocalFunction::with_struct_arguments`, `with_struct_return`,
  `with_variadic` and `call_struct`. The thunks lay struct copies and return
  buffers out in fixed-size frames on the calling thread's stack.
- The Windows stubs take a seventh position (the hidden return pointer) on
  `x86_64` and stack images beyond 127 bytes (32-bit displacements) on `x86`;
  struct copies and the return buffer share the call's data page.
- The ptrace backends place the return buffer, and on a 64-bit Wine target
  the struct copies, in the synthetic frame, 16-byte aligned above the
  return address and the stack arguments.

### Changed

- Upgrade `memdiver` from 0.5 to 0.6.0 and `windows-sys` from 0.59 to 0.101.0.
  Public signatures carry `memdiver` types (`&Process` parameters), so
  consumers must also move to `memdiver` 0.6. No source changes were needed
  for the upgrade; the MSRV remains Rust 1.92.
- The SysV backends (native Linux and the local thunk) load `XMM0`-`XMM7`
  and push any number of stack eightbytes, as struct arguments need.
- The local `x86` and SysV thunk frames are reordered so their stack images
  come last.

## [0.5.1] - 2026-12-07

### Added

- `local`: `LocalFunction<N>` and `LocalError`, the in-process call thunks
  (inline assembly; Windows `x86` in four conventions with wide stack
  arguments, `x86_64` in the platform convention). Calls allocate nothing.
- `wine`: the native Linux caller into a Windows PE under Wine for both
  bitnesses (`WineBitness`, `WineTarget`, `CallSpec`, `Attached`, `attach`,
  `detect`). A 64-bit target uses the Microsoft x64 frame and recognizes PE
  code by the mapped PE32+ image around the address, since Wine's Unix side
  runs in 64-bit mode too.
- `Float` and `Signature`: declared argument and return types (64-bit
  integers on `x86`, `float`/`double` arguments, a floating-point return),
  taken by `call_typed` (Windows), `Attached::call_typed` (native Linux) and
  `wine::CallSpec::signature`. The Windows stubs load `XMM0`-`XMM3` and store
  `XMM0`, or pop `ST0` on `x86`; the ptrace backends write the `XMM`
  registers through the floating-point register set and read `XMM0`, or read
  `ST0` from a 32-bit Wine thread and round it to the declared type as `fstp`
  would. The local thunks take the
  same declarations (`with_float_arguments`, `with_float_return`).
- `CallStatus::NoFloatResult`.
- `Abi` derives `Hash`.

### Changed

- `wine32` is now a wrapper over `wine` with its 0.5.0 interface, messages and
  behaviour unchanged, so `memdiver-call` 0.5.0 builds against this release.
  `call` (Windows) and `Attached::call` (Linux) keep their 0.5.0 signatures
  and delegate to the typed entry points.
- A native Linux call sets `AL` to the number of vector registers used.
- A 32-bit `wine` call starts on an empty `x87` stack; the saved stack is
  written back afterwards.

## [0.5.0] - 2026-12-06

### Changed

- Upgrade the `memdiver` dependency from 0.4 to 0.5.0. Public signatures carry
  `memdiver` types (`&Process` parameters), so consumers must also move to
  `memdiver` 0.5.
- The MSRV is now Rust 1.92, which `memdiver` 0.5 requires. With it, clippy's
  `collapsible_if` applies to let-chains, so five nested `if`s are written as
  let-chains with the same evaluation order; no behaviour change.

## [0.4.0] - 2026-11-29

### Changed

- Upgrade the `memdiver` dependency from 0.3 to 0.4.0. The backend uses only the
  stable `Process`, `Address`, and `RegionMap` facade and its own declared
  surface is unchanged, but public signatures carry `memdiver` types
  (`&Process` parameters), so consumers must also move to `memdiver` 0.4; the
  crate is not drop-in alongside `memdiver` 0.3.

## [0.3.0] - 2026-11-09

### Changed

- Upgrade the `memdiver` dependency from 0.2 to 0.3.0. The backend uses only the
  stable `Process`, `Address`, and `RegionMap` facade; no source changes were
  needed, and the public `memdiver-call-sys` API is unchanged.

## [0.2.0] - 2026-11-09

### Changed (breaking)

- `windows::Abi` and `wine32::WineAbi` are replaced by one `Abi` enum.
- `CallStatus` is `#[non_exhaustive]`.
- `linux::wait_for_breakpoint` takes the synthetic frame address so it can
  distinguish the real return from the callee executing the interrupted
  instruction; `Attached::call` and `CallOutcome` are `must_use`.
- The attach guards store the saved debug-register state and restore it before
  detaching on unwind.
- Removed `is_supported`, which was always true wherever the crate compiled.

### Fixed

- The xstate buffer is sized from the kernel instead of a fixed 4 KiB.
- The call frame must lie in the interrupted stack region.
- Safe-point waits check the deadline on every iteration, forward genuine
  signals only, bound the post-timeout interrupt wait, and distinguish a
  running tracee from a dead one on `PTRACE_DETACH` `ESRCH`.
- The x64 stub zeroes `AL` before the call and carries the indirect target in
  `R11`; both stubs start with `ENDBR64`/`ENDBR32`.
- The Windows leak is reported before closing the thread handle.
