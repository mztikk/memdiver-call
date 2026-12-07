//! Unsafe platform mechanism for [`memdiver-call`].
//!
//! This crate owns everything that needs `unsafe`: the Linux `ptrace`
//! machinery, the Windows remote-thread machinery, and the in-process call
//! thunks. For remote calls it deliberately contains no policy of its own
//! beyond the mechanism invariants needed to execute a request safely
//! (argument count, address classes, and frame bounds) as defense in depth.
//! [`memdiver-call`] owns the public policy, performs the user-facing
//! validation, and maps the errors returned here.
//!
//! The in-process API, [`local`], is the exception: its call is an `unsafe
//! fn`, which the safe crate cannot declare (`#![forbid(unsafe_code)]`), so
//! the module validates its own input and [`memdiver-call`] re-exports it as
//! `memdiver_call::local`.
//!
//! [`memdiver-call`]: https://docs.rs/memdiver-call
//!
//! # Supported platforms
//!
//! | Host | Mechanism |
//! |------|-----------|
//! | Linux `x86_64` | `ptrace` + a hardware execution breakpoint |
//! | Windows `x86_64` | `CreateRemoteThread` + a generated stub |
//! | Windows `x86` | `CreateRemoteThread` + a generated 32-bit stub |
//! | Linux `x86_64` → 32-bit Wine PE | `ptrace` in 32-bit compatibility mode + a safe point |
//! | Linux `x86_64` → 64-bit Wine PE | `ptrace`, the Microsoft x64 convention + a safe point in PE code |
//! | In-process, every host above | one stack-restoring assembly thunk per host ([`local`]) |
//!
//! Every backend takes declared argument and return types: [`Signature`]
//! (64-bit `x86` arguments, `float`/`double` arguments and return) and
//! [`Prototype`] (structs by value, a struct return and a variadic parameter
//! list, through the `call_prototype` entry points). [`check_prototype`]
//! refuses what a [`Convention`] cannot place without touching any process.
//!
//! Any other host fails to compile with an explicit diagnostic. Every
//! `unsafe` block in this crate carries a `// SAFETY:` comment naming the
//! invariant it relies on.

#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(unreachable_pub)]

mod check;
mod error;

#[cfg(any(target_os = "linux", test))]
mod debug;
#[cfg(any(target_os = "linux", test))]
mod frame;
#[cfg(any(target_os = "linux", test))]
mod frame_win64;
#[cfg(any(target_os = "linux", test))]
mod frame_x86;
mod structs;
#[cfg(any(windows, test))]
mod stub;
mod types;
#[cfg(any(target_arch = "x86_64", target_os = "linux", test))]
mod win64_args;
#[cfg(any(target_arch = "x86", target_os = "linux", test))]
mod x86_args;
#[cfg(any(target_os = "linux", test))]
mod x87;

#[cfg(target_os = "linux")]
mod linux;
pub mod local;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
pub mod wine;
#[cfg(target_os = "linux")]
pub mod wine32;

pub use check::{Convention, check_prototype};
pub(crate) use error::inspect;
pub use error::{CallOutcome, CallStatus, OsFailure, SysError};
pub use structs::{LayoutError, MAX_STRUCT_SIZE, Scalar, StructLayout, StructValue};
pub use types::{Float, Prototype, Signature};

#[cfg(target_os = "linux")]
pub use linux::{Attached, attach};

#[cfg(windows)]
pub use windows::{Execution, call, call_prototype, call_typed, open_execution};

/// The maximum number of `u64` argument slots a call may use.
pub const MAX_ARGUMENTS: usize = 6;

/// A calling convention for a remote function.
///
/// On `x86_64` only [`Abi::Auto`] is valid. On `x86` (native Windows or a
/// 32-bit Wine target) [`Abi::Auto`] means `cdecl`, and the other conventions
/// are available.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Abi {
    /// The platform default: Microsoft `x86_64`, SysV AMD64, or 32-bit
    /// `cdecl`.
    #[default]
    Auto,
    /// 32-bit `cdecl`.
    Cdecl,
    /// 32-bit Windows `stdcall`.
    Stdcall,
    /// 32-bit Windows `thiscall` (`this` in `ECX`).
    Thiscall,
    /// 32-bit Windows `fastcall` (first two arguments in `ECX`/`EDX`).
    Fastcall,
}

#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(windows, any(target_arch = "x86_64", target_arch = "x86"))
)))]
compile_error!(
    "memdiver-call-sys supports Linux x86_64, Windows x86_64, and Windows x86 only; \
     other host platforms are not implemented"
);

/// Collects the first of several cleanup failures without skipping the others.
#[derive(Default)]
pub(crate) struct Failures(Option<SysError>);

impl Failures {
    /// Records a failure if no earlier one was recorded.
    pub(crate) fn record(&mut self, result: Result<(), SysError>) {
        if self.0.is_none()
            && let Err(error) = result
        {
            self.0 = Some(error);
        }
    }

    /// Records a failure value if no earlier one was recorded.
    #[allow(dead_code)] // used by the Windows backend
    pub(crate) fn record_error(&mut self, error: Option<SysError>) {
        if self.0.is_none() {
            self.0 = error;
        }
    }

    /// Returns the first recorded failure.
    #[allow(dead_code)] // used by the Windows backend
    pub(crate) fn into_option(self) -> Option<SysError> {
        self.0
    }

    /// Returns the first recorded failure as an error.
    #[allow(dead_code)] // used by the Linux backend
    pub(crate) fn into_result(self) -> Result<(), SysError> {
        match self.0 {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
