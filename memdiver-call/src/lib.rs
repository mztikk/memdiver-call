//! Call functions inside another local process.
//!
//! `memdiver-call` invokes a function that lives in another process on the same
//! machine and returns its result. It is built on the public
//! [`memdiver`] facade: process pinning, memory reads and writes, regions,
//! modules, and exports all go through `memdiver`, and `memdiver` is not
//! modified or reimplemented.
//!
//! This is the external-memory-tool meaning of "remote call", not network RPC
//! and not `.so`/DLL injection for its own sake.
//!
//! # How it works
//!
//! | Platform | Mechanism |
//! |----------|-----------|
//! | Linux `x86_64` | `ptrace` attaches to the main thread, a hardware execution breakpoint is placed at the interrupted instruction, `RIP`/`RSP`/argument registers are redirected, and the full thread state is restored afterwards. No target code is written. |
//! | Windows `x86_64` and `x86` | A generated machine-code stub is written into a remote `PAGE_READWRITE` page, changed to `PAGE_EXECUTE_READ`, and run by `CreateRemoteThread`. The stub stores the result and a completion flag in a separate allocation. |
//!
//! Both mechanisms are invasive. On Linux the target shows a `TracerPid`, one
//! thread is stopped and redirected, and an in-flight syscall can return
//! `EINTR`. On Windows the target gains a thread and loader notifications fire.
//!
//! # Supported matrix
//!
//! - Host and target both `x86_64` on Linux or Windows, or both `x86` on
//!   Windows. Cross-bitness and WOW64 return [`Error::Unsupported`].
//! - Up to six arguments, passed in `u64` slots: integers and pointers,
//!   `float`/`double` values declared with
//!   [`CallOptions::with_float_arguments`], and structs.
//! - An integer or pointer return value, or a floating-point one declared
//!   with [`CallOptions::with_float_return`], returned as `u64` bits.
//! - Structs of up to [`MAX_STRUCT_SIZE`] bytes passed by value
//!   ([`CallOptions::with_struct_arguments`]) and returned by value
//!   ([`CallOptions::with_struct_return`] and [`RemoteCaller::call_struct`]),
//!   and variadic functions ([`CallOptions::with_variadic`]).
//! - One synchronous call that runs to completion. There is no timeout and no
//!   cancellation.
//! - A writable [`memdiver::Process`]. Read-only handles are rejected before
//!   any operating-system execution resource is opened.
//! - On `x86_64`, only [`CallAbi::Auto`] is valid. On Windows `x86`,
//!   `cdecl`, `stdcall`, `thiscall`, and `fastcall` are available.
//!
//! Everything else returns [`Error::Unsupported`] or is not part of the API.
//!
//! # Return values
//!
//! The result is the raw 64-bit return value: `RAX` on `x86_64`, `EDX:EAX` on
//! `x86`. Only the bits belonging to the function's declared return type are
//! defined. A function returning a 32-bit `BOOL`, `int`, or `HRESULT` may
//! leave the upper half unspecified — the upper 32 bits of `RAX` on `x86_64`,
//! and `EDX` on `x86` — so cast the result to the declared type before
//! comparing it:
//!
//! ```no_run
//! # use memdiver::Address;
//! # use memdiver_call::{CallOptions, RemoteCaller};
//! # fn main() -> Result<(), memdiver_call::Error> {
//! # let caller = RemoteCaller::open(4242)?;
//! let raw = caller.call(Address::new(0x1400_0100), &[], &CallOptions::new())?;
//! let ok = raw as u32 != 0; // a function returning a 32-bit `BOOL`
//! # Ok(())
//! # }
//! ```
//!
//! A function returning a 64-bit integer uses the full value.
//!
//! A floating-point value travels as its IEEE 754 bits. Declare which
//! arguments are [`Float::F32`] or [`Float::F64`] and the return type, and the
//! backend places them where the convention wants them (stack slots on `x86`,
//! vector registers on `x86_64`) and reads the result from `XMM0` or `ST0`:
//!
//! ```no_run
//! # use memdiver::Address;
//! # use memdiver_call::{CallOptions, Float, RemoteCaller};
//! # fn main() -> Result<(), memdiver_call::Error> {
//! # let caller = RemoteCaller::open(4242)?;
//! // double scale(double factor, int count, float bias)
//! let options = CallOptions::new()
//!     .with_float_arguments(&[(0, Float::F64), (2, Float::F32)])
//!     .with_float_return(Float::F64);
//! let args = [1.5f64.to_bits(), 3, u64::from(0.25f32.to_bits())];
//! let raw = caller.call(Address::new(0x1400_0200), &args, &options)?;
//! let scaled = f64::from_bits(raw);
//! # let _ = scaled;
//! # Ok(())
//! # }
//! ```
//!
//! An `f32` occupies the low 32 bits of its slot and of the result.
//!
//! # Structs by value and variadic functions
//!
//! A struct passed by value is described by a [`StructLayout`]: its size, its
//! alignment, and the scalar field at each offset, which decide where SysV
//! AMD64 places it. A [`StructValue`] carries its bytes in the target's
//! layout. The struct argument's `u64` slot is a placeholder and must be 0.
//! A function that returns a struct is called with
//! [`RemoteCaller::call_struct`], which returns the struct's bytes:
//!
//! ```no_run
//! # use memdiver::Address;
//! # use memdiver_call::{CallOptions, Float, RemoteCaller, Scalar, StructLayout, StructValue};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let caller = RemoteCaller::open(4242)?;
//! // struct Vec2 { float x, y; };
//! let vec2 = StructLayout::new(8, 4, &[(0, Scalar::F32), (4, Scalar::F32)])?;
//!
//! // float length(int id, struct Vec2 v);
//! let bytes = [3.0f32.to_le_bytes(), 4.0f32.to_le_bytes()].concat();
//! let options = CallOptions::new()
//!     .with_struct_arguments(&[(1, StructValue::new(vec2.clone(), &bytes)?)])
//!     .with_float_return(Float::F32);
//! let raw = caller.call(Address::new(0x1400_0300), &[7, 0], &options)?;
//! let length = f32::from_bits(raw as u32);
//!
//! // struct Vec2 make(float x, float y);
//! let options = CallOptions::new()
//!     .with_float_arguments(&[(0, Float::F32), (1, Float::F32)])
//!     .with_struct_return(vec2);
//! let args = [u64::from(1.0f32.to_bits()), u64::from(2.0f32.to_bits())];
//! let made: Vec<u8> = caller.call_struct(Address::new(0x1400_0400), &args, &options)?;
//! assert_eq!(made.len(), 8);
//! # let _ = length;
//! # Ok(())
//! # }
//! ```
//!
//! SysV AMD64 passes structs of up to 16 bytes in integer and vector
//! registers by eightbyte and larger ones on the stack; Microsoft x64 passes
//! structs of 1, 2, 4 or 8 bytes as integers and others by the address of a
//! copy the backend places in the target; `x86` copies them onto the stack.
//! Returns come back in registers or through a hidden pointer to a buffer the
//! backend provides. On `x86`, the cases MSVC and MinGW place differently are
//! refused: see [`CallOptions::with_struct_arguments`] and
//! [`CallOptions::with_struct_return`].
//!
//! A variadic function such as `sprintf` declares its named parameters with
//! [`CallOptions::with_variadic`]. C passes a `float` through `...` as a
//! `double`, so a variadic argument is declared [`Float::F64`]:
//!
//! ```no_run
//! # use memdiver::Address;
//! # use memdiver_call::{CallOptions, Float, RemoteCaller};
//! # fn main() -> Result<(), memdiver_call::Error> {
//! # let caller = RemoteCaller::open(4242)?;
//! # let (buffer, format) = (0x5000_0000u64, 0x5000_1000u64);
//! // int sprintf(char *buffer, const char *format, ...);
//! let options = CallOptions::new()
//!     .with_variadic(2)
//!     .with_float_arguments(&[(3, Float::F64)]);
//! let args = [buffer, format, 42, 2.5f64.to_bits()];
//! let written = caller.call(Address::new(0x1400_0500), &args, &options)?;
//! # let _ = written;
//! # Ok(())
//! # }
//! ```
//!
//! # In-process calls
//!
//! [`local::LocalFunction`] calls a function in the calling process itself,
//! on the calling thread, with the same argument and return model: every
//! `x86` convention on Windows `x86`, and the platform convention on Windows
//! and Linux `x86_64`. It is the tool for code that already runs inside the
//! target, such as an injected module; see [`local`].
//!
//! # Wine targets
//!
//! [`RemoteCaller::open_wine`] calls into a 32-bit and
//! [`RemoteCaller::open_wine64`] into a 64-bit Windows PE that Wine hosts on
//! this Linux machine. Wine executes the PE natively (a 32-bit PE in 32-bit
//! compatibility mode) and maps it at its Windows virtual addresses, so a
//! normal `ptrace` attachment can redirect the thread.
//!
//! For both:
//!
//! * The PID must be the **PE-hosting process** (the one whose command line is
//!   the `.exe`), not the `wine` launcher.
//! * A caller that spawns Wine should set `PR_SET_CHILD_SUBREAPER` before
//!   spawning. Wine reparents the PE host, and under Yama `ptrace_scope = 1`
//!   only descendants are traceable. Processes started by Steam/Proton may
//!   live in a different PID namespace and cannot be reached from outside
//!   their container.
//! * A thread stopped inside a Wine syscall runs Wine's Unix-side code on
//!   Wine's own stack and cannot be redirected into PE code. Use
//!   [`CallOptions::with_safe_point`] with an instruction the main thread
//!   reaches regularly, for example the instruction after `SwapBuffers`
//!   returns or a per-frame tick entry. The backend waits for a hardware
//!   breakpoint there, bounded by
//!   [`CallOptions::with_safe_point_timeout`], and reuses the same breakpoint
//!   for the return. Without a safe point a call is only made when the
//!   attach already stops the thread in PE code.
//! * PE exports cannot be resolved by `memdiver` on Linux, so `call_export`
//!   returns [`Error::Unsupported`]; pass the function address to `call`.
//!
//! A 32-bit target ([`TargetKind::Wine32`]):
//!
//! * Tells PE code apart by the code segment: only 32-bit-mode stops
//!   (`CS = 0x23`) can be redirected; Wine's Unix side runs in 64-bit mode
//!   (`CS = 0x33`).
//! * Arguments are 32-bit values unless declared wide with
//!   [`CallOptions::with_wide_arguments`]; a wide argument occupies two stack
//!   slots, low word first. Register arguments (the `thiscall` `this` and the
//!   two `fastcall` registers) must be 32-bit. The result is `EDX:EAX`; for a
//!   32-bit return value only the low half is meaningful. All 32-bit
//!   conventions are available.
//! * Every call starts on an empty `x87` stack, as the convention requires,
//!   even when the safe point is in the middle of an `x87` computation; the
//!   thread's own stack is restored afterwards. Floating-point arguments are
//!   stack slots. A declared floating-point return is read from `ST0` and the
//!   80-bit value is rounded to the declared type as `fstp` would. A function
//!   that leaves no value there fails with [`CallStatus::NoFloatResult`].
//! * 64-bit arguments are supported in stack positions; 64-bit register
//!   arguments are rejected.
//!
//! A 64-bit target ([`TargetKind::Wine64`]):
//!
//! * Cannot use the code segment, because Wine's Unix side is 64-bit too: a
//!   stop or safe point counts as PE code only inside a mapped `x86_64`
//!   PE32+ image (the `SizeOfImage` span of the nearest file-backed PE header
//!   at or below it). A safe point outside one is refused before anything is
//!   armed.
//! * Uses the Microsoft x64 convention only ([`CallAbi::Auto`]): the first
//!   four arguments in `RCX`, `RDX`, `R8`, `R9`, a zeroed 32-byte shadow
//!   space, then arguments five and six on the stack. Every argument is a
//!   full 64-bit value, so wide declarations are refused. The result is
//!   `RAX`. When any argument is floating-point, arguments 0-3 are loaded into
//!   `XMM0`-`XMM3` as well, and a floating-point result is read from `XMM0`.
//! * C++ exceptions or `longjmp` unwinding through the synthetic frame are
//!   unsupported. The call runs on the game's main thread under its locks and
//!   thread-local state, which is the caller's risk.
//! * Debug-register state is captured before the safe-point wait. Hardware
//!   breakpoints the target installs during the wait are overwritten when the
//!   return breakpoint is re-armed and are not restored afterwards.
//!
//! # Safety
//!
//! The functions are safe Rust with respect to the caller's own memory, but a
//! call can **crash or corrupt the target**. The library cannot validate a
//! function signature, a calling convention, or the side effects of the called
//! code. Pointer arguments are raw target addresses; the caller owns the
//! pointed-to memory and its lifetime. The target may deadlock if the called
//! function needs a lock held by a thread that is stopped or by the calling
//! thread.
//!
//! Use this only on processes you own or are explicitly authorized to inspect.
//!
//! # Requirements
//!
//! - Linux: permission to `ptrace` the target. Under Yama
//!   `kernel.yama.ptrace_scope = 1` a normal user can trace a descendant; other
//!   targets need `CAP_SYS_PTRACE` or `PR_SET_PTRACER`. CET shadow stack
//!   (`SHSTK`) targets are refused.
//! - Windows: `PROCESS_CREATE_THREAD`, `PROCESS_QUERY_INFORMATION`,
//!   `PROCESS_VM_OPERATION`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, and
//!   `PROCESS_SYNCHRONIZE` on the target.
//!
//! # Example
//!
//! ```no_run
//! use memdiver_call::{Address, CallOptions, RemoteCaller};
//!
//! # fn main() -> Result<(), memdiver_call::Error> {
//! let caller = RemoteCaller::open(4242)?;
//! let result = caller.call(Address::new(0x1400_0100), &[1, 2], &CallOptions::new())?;
//! println!("remote function returned {result}");
//! # Ok(())
//! # }
//! ```
//!
//! # Limitations
//!
//! No timeout, cancellation, asynchronous calls, or thread hijacking; no SIMD
//! vector, `long double`, or C++ `thiscall` on `x86_64` support, and no struct
//! over [`MAX_STRUCT_SIZE`] bytes; no general remote allocation or string
//! marshalling;
//! no ARM64; no Linux thread selection beyond the main thread; no `WOW64` or
//! native cross-bitness calls. A call that never returns hangs the caller.
//!
//! Linux and Wine calls hijack the interrupted thread's stack below its
//! current `RSP`. Only 4 KiB of mapped stack below the frame is guaranteed, so
//! a callee with a large stack frame or deep recursion can reach the guard page
//! and crash the target. The synthetic frame has no unwind metadata: C++
//! exceptions, `longjmp`, or a `backtrace` that unwinds past the called
//! function are unsupported on native Linux and Wine targets too, not only on
//! Windows.
//!
//! The return breakpoint is placed at the interrupted instruction. A hit is
//! recognized as the return by checking the stack pointer, and an early hit is
//! stepped over with the resume flag. A callee that executes that instruction
//! with a stack pointer above the synthetic frame can still be mistaken for the
//! return (rare). Signal-delivery stops are forwarded to the target; a
//! job-control group-stop aborts the call, and a fatal signal raised while the
//! call runs is delivered when the tracer detaches.
//!
//! On Windows the generated stub has no unwind metadata, so C++ exceptions
//! must not cross it. Native Windows Control Flow Guard and CET behaviour is
//! not verified by this project's local test suite.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod caller;
mod error;
pub mod local;
mod options;

pub use caller::{RemoteCaller, TargetKind};
pub use error::{CallStatus, Error, PlatformError};
pub use memdiver_call_sys::{
    Float, LayoutError, MAX_STRUCT_SIZE, Scalar, StructLayout, StructValue,
};
pub use options::{CallAbi, CallOptions};

// Re-export the `memdiver` types that appear in this crate's public signatures
// so a user does not need a second direct dependency just to name them.
pub use memdiver::{Address, Process};
