//! In-process calls: call a function in the calling process.
//!
//! [`LocalFunction`] calls a function at a raw address in the current
//! process, on the calling thread, with the remote caller's argument model:
//! up to six integer or pointer arguments in `u64` slots and the raw integer
//! return value (`RAX` on `x86_64`, `EDX:EAX` on `x86`).
//!
//! | Host | Conventions |
//! |------|-------------|
//! | Windows `x86` | `cdecl` ([`CallAbi::Auto`]), `stdcall`, `thiscall`, `fastcall`; 64-bit stack arguments with [`LocalFunction::with_wide_arguments`] |
//! | Windows `x86_64` | Microsoft x64 ([`CallAbi::Auto`]) |
//! | Linux `x86_64` | SysV AMD64 ([`CallAbi::Auto`]) |
//!
//! Prepare a function once with [`LocalFunction::new`], which checks the
//! argument count at compile time and the address and convention at run
//! time, then call it with [`LocalFunction::call`]. The call is `unsafe`: the
//! library cannot know the function's real signature, what its pointer
//! arguments must point to, or which thread it must run on. A call does not
//! allocate, so it can be made from inside a hook.
//!
//! The types live in `memdiver-call-sys`, because this crate forbids `unsafe`
//! code and the call is an `unsafe fn`. [`LocalError`] converts into
//! [`crate::Error`], so `?` works in code that returns it, and every
//! [`CallAbi`] converts into the convention [`LocalFunction::new`] takes.
//!
//! [`CallAbi`]: crate::CallAbi
//! [`CallAbi::Auto`]: crate::CallAbi::Auto
//!
//! # Example
//!
//! ```
//! use memdiver_call::local::LocalFunction;
//! use memdiver_call::{Address, CallAbi};
//!
//! extern "C" fn add(a: usize, b: usize) -> usize {
//!     a + b
//! }
//!
//! # fn main() -> Result<(), memdiver_call::Error> {
//! let address = Address::new(add as extern "C" fn(usize, usize) -> usize as usize as u64);
//! let function = LocalFunction::<2>::new(address, CallAbi::Auto)?;
//! // SAFETY: `add` is a `cdecl`/platform-default function of two integers.
//! let sum = unsafe { function.call([2, 3]) }?;
//! assert_eq!(sum as usize, 5);
//! # Ok(())
//! # }
//! ```

pub use memdiver_call_sys::local::{LocalError, LocalFunction};
