# memdiver-call

[![crates.io](https://img.shields.io/crates/v/memdiver-call.svg)](https://crates.io/crates/memdiver-call)
[![docs.rs](https://docs.rs/memdiver-call/badge.svg)](https://docs.rs/memdiver-call)
[![license](https://img.shields.io/crates/l/memdiver-call.svg)](#msrv-and-licensing)

```sh
cargo add memdiver-call
```

Call a function inside another local process on **Linux `x86_64`** and
**Windows `x86_64` / `x86`**.

It also reaches a **32-bit or 64-bit Windows PE hosted by Wine** from a
**native Linux `x86_64`** caller, which is the usual setup for a Linux tool
driving a Windows game, and calls functions **in its own process** with the
same argument model (`memdiver_call::local`), for code that already runs
inside the target, such as an injected module.

`memdiver-call` is an independent library built on the public
[`memdiver`](https://crates.io/crates/memdiver) facade. `memdiver` performs
process discovery, pinning, memory reads and writes, region queries, modules,
and export resolution; `memdiver-call` adds the execution mechanism that
`memdiver` deliberately omits. The `memdiver` crate is not modified, forked, or
vendored.

```rust
use memdiver_call::{Address, CallOptions, RemoteCaller};

let caller = RemoteCaller::open(pid)?;
let result = caller.call(Address::new(address), &[1, 2], &CallOptions::new())?;
```

## How it works

| Platform | Mechanism |
|----------|-----------|
| Linux `x86_64` | `ptrace` attaches to the target's main thread, a **hardware execution breakpoint** is placed at the interrupted instruction, `RIP`/`RSP` and the argument registers are redirected, and the full thread state is restored. No target code is written. |
| Windows `x86_64` / `x86` | A generated machine-code stub is written into a remote `PAGE_READWRITE` page, changed to `PAGE_EXECUTE_READ`, and run with `CreateRemoteThread`. The stub stores the result and a completion flag in a **separate** writable allocation. |
| Native Linux `x86_64` → 32-bit Windows PE under Wine | `ptrace` attaches to the PE-hosting process, waits for a **safe-point** hardware breakpoint in 32-bit code, redirects `EIP`/`ESP` with the Windows `x86` ABI, and uses the same breakpoint for the return. |
| Native Linux `x86_64` → 64-bit Windows PE under Wine | The same, with a safe point that must lie in a mapped 64-bit PE image, and the Microsoft x64 ABI (`RCX`/`RDX`/`R8`/`R9`, a 32-byte shadow space, `RAX` result). |
| In-process (`local::LocalFunction`) | A prepared function is called on the calling thread through a small inline-assembly thunk: no allocation, no other thread, no target memory written. |

Both mechanisms are invasive and observable; see
[Observability](#observability). This is not network RPC and not DLL/`.so`
injection for its own sake.

## Feature matrix (v1)

| Capability | Linux `x86_64` | Windows `x86_64` | Windows `x86` |
|---|:---:|:---:|:---:|
| `RemoteCaller::open` / `new` | yes | yes | yes |
| `call` / `call_export` | yes | yes | yes |
| Same-bitness target | yes | yes | yes |
| 0–6 integer/pointer arguments (`u64` slots) | yes | yes | yes (each value must fit in 32 bits) |
| Integer/pointer return as `u64` | yes | yes | yes (`EDX:EAX`) |
| `float`/`double` arguments (`with_float_arguments`) | `XMM0`–`XMM7` in order | `XMM0`–`XMM3` by position, then stack | stack slots |
| `float`/`double` return (`with_float_return`) | `XMM0` | `XMM0` | `ST0` |
| Structs by value (`with_struct_arguments`, up to 128 bytes) | by eightbyte in integer and vector registers up to 16 bytes, else on the stack | 1/2/4/8 bytes as an integer, others by pointer to a copy | copied onto the stack (not `fastcall`) |
| Struct return (`with_struct_return` + `call_struct`) | `RAX`/`RDX`/`XMM0`/`XMM1` up to 16 bytes, else hidden pointer | `RAX` for 1/2/4/8 bytes, else hidden pointer | `EDX:EAX` for 1/2/4/8 bytes, else hidden pointer (not `thiscall`/`fastcall`) |
| Variadic functions (`with_variadic`) | yes (`AL` = vector registers used) | yes | `cdecl` only |
| `Auto` ABI | SysV AMD64 | Microsoft x64 | `cdecl` |
| `cdecl` | — | — | yes |
| `stdcall` | — | — | yes |
| `thiscall` | — | — | yes |
| `fastcall` | — | — | yes |
| Main-thread selection (`with_thread(pid)`) | yes | no | no |
| CET shadow stack (`SHSTK`) target | refused | — | — |
| Timeout / cancellation | no | no | no |
| Cross-bitness / WOW64 | no | no | no |
| ARM64 | no | no | no |
| SIMD vectors, `long double`, structs over 128 bytes | no | no | no |
| General remote allocation / string marshalling | no | no | no |

Anything outside the matrix returns `memdiver_call::Error::Unsupported` or is
not part of the API. Cross-bitness targets are rejected during `open`/`new`
except for the explicit native-Linux-to-Wine modes below.

### Native Linux `x86_64` → 32-bit Windows PE under Wine

| Capability | |
|---|:---:|
| `RemoteCaller::open_wine` / `new_wine` | yes |
| `call` with 0–6 arguments | yes |
| 32-bit arguments and 64-bit stack arguments | yes (`with_wide_arguments`) |
| `float`/`double` arguments | yes (stack slots) |
| `cdecl` / `stdcall` / `thiscall` / `fastcall` | yes |
| `u64` result (`EDX:EAX`) | yes |
| `float`/`double` result | yes (read from `ST0`; a function that leaves none fails with `CallStatus::NoFloatResult`) |
| Structs by value | yes (copied onto the stack; not `fastcall`) |
| Struct return (`call_struct`) | yes (`EDX:EAX` for 1/2/4/8 bytes, else a hidden pointer to a buffer in the call frame; not `thiscall`/`fastcall`) |
| Variadic functions | yes (`cdecl`) |
| `with_safe_point` | yes; required whenever the thread stop is not already in 32-bit mode |
| `with_thread` beyond the main thread | no |
| `call_export` | no; pass the function address |
| Host | Linux `x86_64` only |

### Native Linux `x86_64` → 64-bit Windows PE under Wine

| Capability | |
|---|:---:|
| `RemoteCaller::open_wine64` / `new_wine64` | yes |
| `call` with 0–6 arguments | yes (full 64-bit values) |
| Microsoft x64 convention (`Auto`) | yes; every other convention is refused |
| `with_wide_arguments` | no; every argument is already 64-bit |
| `float`/`double` arguments | yes (`XMM0`–`XMM3` by position, then stack slots) |
| `u64` result (`RAX`) | yes |
| `float`/`double` result | yes (`XMM0`) |
| Structs by value | yes (1/2/4/8 bytes as an integer, others by pointer to a copy in the call frame) |
| Struct return (`call_struct`) | yes (`RAX` for 1/2/4/8 bytes, else a hidden pointer to a buffer in the call frame) |
| Variadic functions | yes |
| `with_safe_point` | yes; must lie in a 64-bit PE image, and is required whenever the thread stop is not already in PE code |
| `with_thread` beyond the main thread | no |
| `call_export` | no; pass the function address |
| Host | Linux `x86_64` only |

`open_wine` opens only a 32-bit and `open_wine64` only a 64-bit PE; each
refuses the other bitness with `Error::Unsupported`.

### In-process calls (`memdiver_call::local`)

| Capability | Linux `x86_64` | Windows `x86_64` | Windows `x86` |
|---|:---:|:---:|:---:|
| `LocalFunction::<N>::new` + `unsafe call` | yes | yes | yes |
| 0–6 integer/pointer arguments (checked at compile time) | yes | yes | yes (each value must fit in 32 bits unless declared wide) |
| Integer/pointer return as `u64` | `RAX` | `RAX` | `EDX:EAX` |
| `Auto` ABI | SysV AMD64 | Microsoft x64 | `cdecl` |
| `cdecl` / `stdcall` / `thiscall` / `fastcall` | — | — | yes |
| 64-bit stack arguments (`with_wide_arguments`) | — | — | yes |
| `float`/`double` arguments (`with_float_arguments`) | `XMM0`–`XMM7` in order | `XMM0`–`XMM3` by position, then stack | stack slots |
| `float`/`double` return (`with_float_return`) | `XMM0` | `XMM0` | `ST0`, popped |
| Structs by value (`with_struct_arguments`; the slot holds the struct's address) | yes | yes | yes (not `fastcall`) |
| Struct return (`with_struct_return` + `unsafe call_struct`) | yes | yes | yes (not `thiscall`/`fastcall`) |
| Variadic functions (`with_variadic`) | yes | yes | `cdecl` only |
| Allocation-free call (safe inside a hook) | yes | yes | yes |
| SIMD vectors, `long double`, structs over 128 bytes | no | no | no |

`new` refuses a null address, an address outside an executable region of the
calling process, and a convention the platform does not have; `call` refuses a
value wider than its slot before anything runs. The caller vouches for the
signature and the thread in `call`'s `# Safety` contract.

### Return values

The result is the raw 64-bit return register(s): `RAX` on `x86_64`, `EDX:EAX`
on `x86`. Only the bits belonging to the function's declared return type are
defined. A function returning a 32-bit value (`BOOL`, `int`, `HRESULT`, ...)
may leave the upper half unspecified — the upper 32 bits of `RAX` on `x86_64`,
and `EDX` on `x86` — so cast the result to the declared type before comparing
it. A function returning a 64-bit integer uses the full value.

On a 32-bit target, a 64-bit argument occupies two 32-bit stack slots, low word
first, and is declared with `CallOptions::with_wide_arguments`. Register
arguments — the `thiscall` `this` and the two `fastcall` registers — must be
32-bit; a wide register argument is rejected with `Error::Unsupported`.

### Floating-point arguments and return values

`float` and `double` travel as their IEEE 754 bits in the same `u64` slots.
Declare them, and the backend places each one where the convention wants it:

```rust
use memdiver_call::{Address, CallOptions, Float, RemoteCaller};

// double scale(double factor, int count, float bias)
let options = CallOptions::new()
    .with_float_arguments(&[(0, Float::F64), (2, Float::F32)])
    .with_float_return(Float::F64);
let raw = caller.call(
    Address::new(scale),
    &[1.5f64.to_bits(), 3, u64::from(0.25f32.to_bits())],
    &options,
)?;
let result = f64::from_bits(raw);
```

An `f32` goes in the low 32 bits of its slot (a wider value is refused with
`Error::InvalidArgument`) and comes back the same way
(`f32::from_bits(raw as u32)`). On `x86` floating-point arguments are stack
slots (two for a `double`), `fastcall` gives `ECX`/`EDX` to the first two
integer arguments and skips floating-point ones, and a `thiscall` `this`
cannot be floating-point. Microsoft x64 passes arguments 0–3 in the general
and the vector register of their position, so the backend loads both. SysV
AMD64 counts integer and floating-point arguments separately and sets `AL` to
the number of vector registers used. A floating-point result is read from
`XMM0` on `x86_64` and from `ST0` on `x86`.

### Structs by value and variadic functions

A struct passed by value is described by a `StructLayout` (size, alignment,
and the scalar field at each offset, which decide where SysV AMD64 places
it) and carried by a `StructValue` with its bytes in the target's layout. Its
`u64` slot is a placeholder and must be 0:

```rust
use memdiver_call::{
    Address, CallOptions, Float, RemoteCaller, Scalar, StructLayout, StructValue,
};

// struct Vec2 { float x, y; };  float length(int id, struct Vec2 v);
let vec2 = StructLayout::new(8, 4, &[(0, Scalar::F32), (4, Scalar::F32)])?;
let bytes = [3.0f32.to_le_bytes(), 4.0f32.to_le_bytes()].concat();
let options = CallOptions::new()
    .with_struct_arguments(&[(1, StructValue::new(vec2.clone(), &bytes)?)])
    .with_float_return(Float::F32);
let raw = caller.call(Address::new(length), &[7, 0], &options)?;

// struct Vec2 make(float x, float y);
let options = CallOptions::new()
    .with_float_arguments(&[(0, Float::F32), (1, Float::F32)])
    .with_struct_return(vec2);
let bytes: Vec<u8> = caller.call_struct(Address::new(make), &args, &options)?;
```

The backend passes each struct the way the convention passes it: SysV
AMD64 classifies structs of up to 16 bytes by eightbyte into integer and
vector registers and puts larger ones (or ones whose registers have run out)
on the stack; Microsoft x64 passes structs of 1, 2, 4 or 8 bytes as integers
and any other by the address of a 16-byte aligned copy; `x86` copies the
struct onto the stack. A struct return comes back in registers or through a
hidden pointer to a buffer; the copies and buffers live in the call frame on
Linux and Wine targets (above the return address and the stack arguments,
below the interrupted stack pointer) and in the call's data page on Windows.
`call_struct` returns the bytes, exactly the layout's size.

This is the C convention of free functions. On `x86`, what MSVC and MinGW
do differently is refused before the call: struct arguments to `fastcall`, a
struct `thiscall` `this`, struct returns from `thiscall` and `fastcall`, and
a returned struct holding a single `float` or `double`. Whether an `x86`
struct comes back in `EDX:EAX` follows its size, as MSVC decides it; MinGW
GCC also looks at the field types and returns some structs of 1, 2, 4 or 8
bytes in memory, such as one with an array field of 3 or 6 bytes (`struct {
char c[3]; char d; }`). A layout of scalar fields cannot express that, so such
a MinGW function cannot be called with a declared struct return. MSVC returns
a struct from a C++ member function through a hidden pointer whatever its
size; call those with an explicit pointer argument instead.

A variadic function declares how many named parameters precede the `...`.
C passes a `float` through `...` as a `double`, so a variadic `f32` is
refused:

```rust
// int sprintf(char *buffer, const char *format, ...);
let options = CallOptions::new()
    .with_variadic(2)
    .with_float_arguments(&[(3, Float::F64)]);
let args = [buffer, format, 42, 2.5f64.to_bits()];
let written = caller.call(Address::new(sprintf), &args, &options)?;
```

SysV AMD64 sets `AL` to the number of vector registers used, Microsoft x64
also passes each floating-point value among the first four arguments in its
general register, and on `x86` a variadic function must be `cdecl`.

## Calling a Windows process under Wine

Wine runs 32-bit PE code natively in 32-bit compatibility mode and maps the PE
at its Windows virtual addresses, so a normal `ptrace` attachment can redirect
the thread. `RemoteCaller::open_wine` uses the same hardware-breakpoint
mechanism as the Linux backend and never writes target code.

```rust
use memdiver_call::{Address, CallAbi, CallOptions, RemoteCaller};

let caller = RemoteCaller::open_wine(pid)?;
let options = CallOptions::new()
    .with_safe_point(Address::new(swap_buffers_return))
    .with_abi(CallAbi::Thiscall);
let result = caller.call(Address::new(function), &[this, event_time], &options)?;
```

A function with a 64-bit argument, such as a movement update carrying a
`uint64_t` transport and a `uint8_t` seat, declares the wide slot:

```rust
let options = CallOptions::new()
    .with_safe_point(Address::new(swap_buffers_return))
    .with_wide_arguments(&[1]) // args[1] is the uint64_t transport
    .with_abi(CallAbi::Thiscall);
let result = caller.call(
    Address::new(send_movement_update),
    &[this, transport, seat],
    &options,
)?;
```

The index is the position in `args`, including `this`. A 64-bit return value
uses `EDX:EAX`; a 32-bit return only needs the low half.

**The PID must be the process that hosts the PE**, not the `wine` launcher.
Its Linux command line contains the `.exe` path (for example
`Z:\...\game.exe`). If you spawn Wine yourself, call
`prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)` **before** spawning: Wine forks the
PE host and reparents it, and Yama `ptrace_scope = 1` only allows tracing
descendants. Games started by Steam/Proton may run in a different PID namespace
and cannot be reached from outside their container.

A 64-bit PE is opened with `RemoteCaller::open_wine64` and called with the
Microsoft x64 convention; arguments are full 64-bit values:

```rust
use memdiver_call::{Address, CallOptions, RemoteCaller};

let caller = RemoteCaller::open_wine64(pid)?;
let options = CallOptions::new().with_safe_point(Address::new(frame_tick));
let result = caller.call(Address::new(function), &[this, value], &options)?;
```

### Safe points

A thread stopped inside a Wine syscall runs Wine's Unix-side code on Wine's
own stack and must not be redirected to PE code. On a 32-bit target that code
is told apart by the code segment (64-bit mode, `CS = 0x33`). On a 64-bit
target Wine's Unix side is 64-bit too, so a stop counts as PE code only inside
a mapped `x86_64` PE32+ image: the `SizeOfImage` span of the nearest
file-backed PE header at or below the address. A 64-bit safe point outside
such an image is refused before anything is armed. A safe point is an
instruction address in PE code that the main thread reaches regularly: the instruction after
`SwapBuffers` returns, the loop back-edge, or a per-frame tick entry. The
backend arms a hardware execution breakpoint there, resumes the target until it
arrives, performs the call, and uses the same breakpoint for the return. The
wait is bounded by `with_safe_point_timeout` (default five seconds) and reports
`Error::SafePointTimeout` when the target does not reach the point (for
example while minimized, paused, or loading).

Without a safe point the call is only attempted if the thread happens to be
stopped in PE code (in 32-bit mode for a 32-bit target); otherwise it returns
`Error::Unsupported`. That mode is
useful for tests and simple targets, not for a live game main thread.

### Wine-specific limitations

- On a 32-bit target, arguments are 32-bit unless declared wide with
  `CallOptions::with_wide_arguments`. A wide argument occupies two stack slots
  (low word first), as the Microsoft x86 ABI requires. Register arguments (the
  `thiscall` `this` and the two `fastcall` registers) must be 32-bit; a wide
  register argument is rejected. Up to six declared arguments are accepted.
- A 32-bit call starts on an empty `x87` stack, as the convention requires,
  even when the safe point is in the middle of an `x87` computation; the
  thread's own `x87` stack is restored afterwards.
- On a 64-bit target only the Microsoft x64 convention exists; `with_abi`
  other than `Auto` and `with_wide_arguments` are refused.
- `call_export` returns `Error::Unsupported`; PE exports are not available to
  `memdiver` on Linux. Pass the function address.
- The called function runs on the game's main thread with its TEB, locks, and
  thread-local state. SEH/C++ exceptions that unwind through the synthetic
  frame are unsupported.
- Only the main thread (`TID == PID`) can be selected.
- A call that never returns hangs the caller; there is no cancellation.
- Nothing is bounded except the safe-point wait; the call itself has no
  timeout.

## Requirements

### Linux

* Permission to `ptrace` the target. With Yama
  `kernel.yama.ptrace_scope = 1` (the common default) a normal user can trace a
  descendant process; tracing an unrelated process needs `CAP_SYS_PTRACE` or
  `PR_SET_PTRACER`.
* The target must not already be traced by another debugger; `PTRACE_SEIZE`
  fails with `EPERM`/`EBUSY` and the error is reported, never retried.
* A kernel with `ptrace(PTRACE_SEIZE)` support and x86 debug registers. If the
  target uses all four hardware breakpoints, the call fails with
  `Error::Unsupported` rather than falling back to `int3`.
* Targets with CET shadow stack (`SHSTK`) enabled are refused: the fake-return
  technique does not create a shadow-stack entry, so the callee's `ret` would
  fault.
* For a Wine target: the caller must be able to `ptrace` the PE-hosting
  process. A caller that spawns Wine should be a child subreaper so the
  reparented PE process stays a descendant; otherwise Yama, a different PID
  namespace (Proton/pressure-vessel), or an existing tracer makes the attach
  fail with `Error::Open`.

### Windows

`OpenProcess` requests:

```text
PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_SYNCHRONIZE
```

`memdiver` opens its own handle for memory I/O and does **not** request
`PROCESS_CREATE_THREAD`. If the execution handle is denied, the call fails with
`Error::Open` carrying the raw `GetLastError` code; the request is never
retried with fewer rights. Protected or higher-integrity processes therefore
need an elevated caller.

## Safety

The API is safe Rust with respect to the caller's own memory, but a remote call
can **crash or corrupt the target**. The library cannot validate a function
signature, a calling convention, an argument layout, or the side effects of the
called code. Pointer arguments are raw target addresses; the caller owns the
pointed-to memory and its lifetime. The library does not copy strings or
buffers into the target; struct arguments passed by value are copied into the
call frame or data page for the duration of the call only.

Deadlock is possible: on Linux the target's main thread is redirected, so a
function that needs a lock held by another thread — or that assumes it runs on
that thread or with its thread-local state — can misbehave. On Windows the call
runs on a fresh thread, which has the opposite threading assumptions. The
library cannot solve that generally.

Use this only on processes you own or are explicitly authorized to inspect.

## Limitations

* **No timeout and no cancellation.** A call that never returns hangs the
  caller. There is no safe way to abort a function call in another process;
  `TerminateThread` and detaching a half-executed call are deliberately not
  offered. A hung call is the caller's operational problem.
* **Linux CET shadow stack is unsupported.** Detected and refused.
* **No native Windows CFG/CET verification.** The stub prefers a direct
  `call rel32` (not subject to Control Flow Guard and not an IBT indirect
  branch) and falls back to an indirect `call rax` when it cannot be allocated
  within ±2 GiB of the function. Wine does not enforce CFG/CET, so this
  project's local Windows tests cannot prove those mitigations; native Windows
  CI is configured.
* **No unwind metadata in the Windows stub.** C++ exceptions that unwind
  through the stub are unsupported and can terminate the target.
* **Linux `x86`, ARM64, cross-bitness, and WOW64** are unsupported.
* **Only the main Linux thread** can be selected; any other TID is
  `Unsupported`.
* **No SIMD vector, `long double`, or C++ `thiscall`-on-`x86_64`** argument
  support, and no struct over 128 bytes. `float`, `double`, structs by value
  and variadic calls are supported once declared. A struct's layout is the
  caller's: the library cannot see the target's struct definition. On `x86`
  the struct cases where MSVC and MinGW disagree are refused, and MSVC's C++
  member functions return structs differently from free functions.
* **No general remote allocation** or string/struct marshalling.
* **The call is synchronous** and runs to completion; there is no
  `RemoteCall` handle.
* **Wine 32-bit targets**: 64-bit arguments only in stack positions, no
  `call_export`, only the main thread, and a safe point is required whenever
  the thread is not stopped in 32-bit code. Safe-point waiting is bounded; the
  call is not.
* **Wine 64-bit targets**: the Microsoft x64 convention only, no
  `call_export`, only the main thread, and a safe point in a 64-bit PE image
  is required whenever the thread is not stopped in PE code. A PE image whose
  header page Wine did not map from its file is not recognized, so a safe
  point there is refused rather than trusted.
* **In-process calls**: the caller vouches for the signature, the
  convention, and the calling thread; a wrong declaration is undefined
  behaviour, exactly as with a transmuted function pointer. A struct argument's
  slot holds the address of the struct in the calling process.
* **Stack headroom:** the call frame is placed below the interrupted `RSP` and
  only 4 KiB of mapped stack below it is guaranteed. A callee with a large
  stack frame or deep recursion can reach the guard page and crash the target.
* **Unwinding:** the synthetic frame has no unwind metadata. C++ exceptions,
  `longjmp`, or a `backtrace` that unwinds past the called function are
  unsupported on native Linux and Wine targets too, not only on Windows.
* **Early breakpoint hits:** the return breakpoint is at the interrupted
  instruction. A hit is recognized by the stack pointer and an early hit is
  stepped over with the resume flag; a callee that executes that instruction
  with a stack pointer above the frame can still be mistaken for the return.
* **Signals:** signal-delivery stops received by the traced Linux thread during
  a call are forwarded; a job-control group-stop aborts the call; a fatal
  signal raised while the call runs is delivered when the tracer detaches. A
  signal storm is bounded and fails the call rather than hanging.
* **Wine debug registers:** debug-register state is captured before the
  safe-point wait. Breakpoints the target installs during the wait are
  overwritten by the re-arm and are not restored afterwards.
* **Target death during setup or call** is reported as
  `Error::TargetExited`/`Error::CallFailed`, never as success.
* **A killed caller can leave a Linux target stopped.** If the calling process
  is `SIGKILL`ed during a call, the tracee can remain stopped. `PTRACE_O_EXITKILL`
  is not set by default because killing the target is usually worse.

## Cleanup and errors

Every path restores target state, detaches, closes handles, and frees remote
memory. A cleanup failure is never hidden: `Error::Cleanup` keeps the call
failure in `call` and the cleanup failure in `cleanup`. A call is never
reported as `Ok` after a short transfer, a failed restore, or a failed detach.
A poisoned internal mutex returns `Error::Poisoned` instead of panicking.

On Windows, if the wait for the remote thread fails, the thread may still be
running; the stub/result allocations are deliberately **not** freed (freeing
memory a running thread may touch is a use-after-free) and the leak is
reported as `Error::Leaked`.

## Observability

The operation is not stealthy:

* **Linux:** `/proc/<pid>/status` shows a `TracerPid` while the call runs, one
  thread is stopped and redirected, the debug registers are modified, and an
  in-flight syscall can return `EINTR` (this library sets `orig_rax = -1` to
  cancel a restart, and the fixture tests exercise a target blocked in
  `read(2)`). Target timing and scheduling change.
* **Windows:** a new thread appears in the target (thread-creation telemetry,
  loader/thread-attach notifications, changed timing and memory layout). The
  visible process has new private executable memory only for the duration of
  the call.

## Security and ethics

Remote function invocation is a dual-use primitive: it is legitimate for
debugging, modding with consent, automation of software you own, and research,
and it is also a standard malware technique. This library takes the operating
system's permission model as the only access boundary. Use it only on
processes you own or are explicitly authorized to inspect, and treat the
ability to call into a process as equivalent to the ability to run code in it.

## Example

The workspace contains a runnable example that spawns the test fixture and
calls one of its functions:

```sh
cargo build --workspace
cargo run -p memdiver-call-tests --example call_fixture
```

The library-side code is:

```rust,no_run
use memdiver_call::{Address, CallOptions, RemoteCaller};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let caller = RemoteCaller::open(1234)?;
let value = caller.call(Address::new(0x7f00_0000_1000), &[2, 3], &CallOptions::new())?;
println!("remote result: {value}");
# Ok(())
# }
```

To try it against your own program, compile a C or Rust child with an
`extern "C"` function, print the function's address and PID, keep the child
running, and pass those values to `RemoteCaller`. Never point the API at a
process you do not own.

## Testing

```sh
cargo test --workspace
```

End-to-end tests spawn a fixture child, resolve its function addresses, call
them through the public API, and verify the child still answers `PING` after
every call. The Linux tests run the fixture blocked in `read(2)` (the
`orig_rax` regression), two consecutive calls, pointer arguments, a target that
exits during a call, concurrent calls through one caller, and `call_export`
including the non-executable data-export rejection.

Windows `x86_64` and `x86` tests run under Wine locally:

```sh
WINEPREFIX="$PWD/.wine-x64" WINEDEBUG=-all \
    CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine \
    cargo test --workspace --target x86_64-pc-windows-gnu
WINEPREFIX="$PWD/.wine-wow64" WINEDEBUG=-all \
    CARGO_TARGET_I686_PC_WINDOWS_GNU_RUNNER=wine \
    cargo test --workspace --target i686-pc-windows-gnu
```

The prefixes are created inside the workspace and are ignored by Git.

### Wine 32-bit tests

The native-Linux-to-Wine tests are opt-in because they need Wine, MinGW, and a
prebuilt i686 fixture:

```sh
cargo build -p memdiver-call-tests --target i686-pc-windows-gnu \
    --bin memdiver-call-fixture
WINEPREFIX="$PWD/target/wine32-test-prefix" WINEDEBUG=-all \
    cargo test -p memdiver-call-tests --features wine32-tests --test wine32
```

They spawn a 32-bit Windows fixture under Wine with a spin-loop tick, find the
PE-hosting process as a child subreaper, and exercise the safe point,
`cdecl`/`stdcall`/`thiscall`/`fastcall`, pointer arguments, floating-point
arguments and `ST0` results (and the report of a missing one), struct
arguments and returns (with a `stdcall` struct call and the refusals), a
variadic `sprintf`, a safe point reached with a full `x87` stack, timeout,
target exit, and serialized concurrent calls.

### Wine 64-bit tests

The same, opt-in, for a 64-bit fixture:

```sh
cargo build -p memdiver-call-tests --target x86_64-pc-windows-gnu \
    --bin memdiver-call-fixture
cargo test -p memdiver-call-tests --features wine64-tests --test wine64 \
    -- --test-threads=1
```

They use the prefix `target/wine64-test-prefix` and cover the register and
stack arguments (with the shadow space), a full 64-bit return, pointer
arguments, floating-point arguments by position and an `XMM0` result, struct
arguments and returns, a variadic `sprintf`, a call from a stop in PE code
without a safe point, the refusal of
a stop in Wine's Unix side and of a safe point outside a PE image, the
convention refusals, timeout, target exit, serialized concurrent calls, and
the refusal of each constructor for the other bitness.

## MSRV and licensing

Rust 1.92 (edition 2024). Licensed under MIT OR Apache-2.0.

## Version

This source is `memdiver-call` 0.6.0 and `memdiver-call-sys` 0.6.0. The
crates are on crates.io:

* https://crates.io/crates/memdiver-call
* https://crates.io/crates/memdiver-call-sys

Documentation is built at <https://docs.rs/memdiver-call>.
