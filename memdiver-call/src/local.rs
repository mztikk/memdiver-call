//! In-process calls: call a function in the calling process.
//!
//! [`LocalFunction`] calls a function at a raw address in the current
//! process, on the calling thread, with the remote caller's argument model:
//! up to six arguments in `u64` slots and the raw return value (`RAX` on
//! `x86_64`, `EDX:EAX` on `x86`). Arguments are integers or pointers unless
//! declared `float` or `double` with [`LocalFunction::with_float_arguments`]
//! or structs with [`LocalFunction::with_struct_arguments`];
//! [`LocalFunction::with_float_return`] makes the result the bits of a
//! floating-point return value (`XMM0` on `x86_64`, `ST0` on `x86`), and a
//! function declared with [`LocalFunction::with_struct_return`] is called with
//! [`LocalFunction::call_struct`]. [`LocalFunction::with_variadic`] declares a
//! variadic function.
//!
//! | Host | Conventions |
//! |------|-------------|
//! | Windows `x86` | `cdecl` ([`CallAbi::Auto`]), `stdcall`, `thiscall`, `fastcall`; 64-bit stack arguments with [`LocalFunction::with_wide_arguments`]; floating-point arguments on the stack |
//! | Windows `x86_64` | Microsoft x64 ([`CallAbi::Auto`]); arguments 0-3 in both their general and their vector register |
//! | Linux `x86_64` | SysV AMD64 ([`CallAbi::Auto`]); floating-point arguments in `XMM0`-`XMM7` in order |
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
//!
//! A struct argument's slot holds the address of the struct in this process;
//! the call passes a copy the way the convention passes that struct:
//!
//! ```
//! use memdiver_call::local::LocalFunction;
//! use memdiver_call::{Address, CallAbi, Scalar, StructLayout};
//!
//! #[repr(C)]
//! struct Pair {
//!     a: i32,
//!     b: i32,
//! }
//!
//! extern "C" fn swap(pair: Pair) -> Pair {
//!     Pair { a: pair.b, b: pair.a }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let layout = StructLayout::new(8, 4, &[(0, Scalar::I32), (4, Scalar::I32)])?;
//! let address = Address::new(swap as extern "C" fn(Pair) -> Pair as usize as u64);
//! let function = LocalFunction::<1>::new(address, CallAbi::Auto)?
//!     .with_struct_arguments(&[(0, &layout)])?
//!     .with_struct_return(&layout)?;
//! let pair = Pair { a: 1, b: 2 };
//! let mut result = [0u8; 8];
//! // SAFETY: the declarations match `swap`; the slot holds the address of a
//! // live `Pair`.
//! unsafe { function.call_struct([&raw const pair as usize as u64], &mut result) }?;
//! assert_eq!(result, [2, 0, 0, 0, 1, 0, 0, 0]);
//! # Ok(())
//! # }
//! ```
//!
//! A function with floating-point arguments or return value declares them:
//!
//! ```
//! use memdiver_call::local::LocalFunction;
//! use memdiver_call::{Address, CallAbi, Float};
//!
//! extern "C" fn scale(value: usize, factor: f32) -> f64 {
//!     value as f64 * f64::from(factor)
//! }
//!
//! # fn main() -> Result<(), memdiver_call::Error> {
//! let address = Address::new(scale as extern "C" fn(usize, f32) -> f64 as usize as u64);
//! let function = LocalFunction::<2>::new(address, CallAbi::Auto)?
//!     .with_float_arguments(&[(1, Float::F32)])?
//!     .with_float_return(Float::F64);
//! // SAFETY: the declarations match `scale`.
//! let raw = unsafe { function.call([4, u64::from(0.5f32.to_bits())]) }?;
//! assert_eq!(f64::from_bits(raw), 2.0);
//! # Ok(())
//! # }
//! ```

pub use memdiver_call_sys::local::{LocalError, LocalFunction};
