//! In-process calls: call a function in the calling process.
//!
//! [`LocalFunction`] is the in-process counterpart of the remote caller. It
//! calls a function at a raw address in the current process, on the calling
//! thread, with the same argument model: up to six arguments in `u64` slots
//! and the raw return value. Arguments are integers or pointers unless
//! declared floating-point or structs, and the return value is an integer
//! unless a floating-point or struct return is declared.
//!
//! | Host | Conventions | Integer return | Floating-point arguments and return | Structs by value |
//! |------|-------------|----------------|-------------------------------------|------------------|
//! | Windows `x86` | `cdecl` (`Auto`), `stdcall`, `thiscall`, `fastcall`; 64-bit stack arguments | `EDX:EAX` | stack slots; `ST0` | copied onto the stack; returned in `EDX:EAX` (1, 2, 4, 8 bytes) or through a hidden pointer |
//! | Windows `x86_64` | Microsoft x64 (`Auto`) | `RAX` | `XMM0`-`XMM3` by position, then stack slots; `XMM0` | 1, 2, 4, 8 bytes as an integer, others by pointer to a copy; returned in `RAX` or through a hidden pointer |
//! | Linux `x86_64` | SysV AMD64 (`Auto`) | `RAX` | `XMM0`-`XMM7` in order; `XMM0` | up to 16 bytes in registers by eightbyte, others on the stack; returned in `RAX`/`RDX`/`XMM0`/`XMM1` or through a hidden pointer |
//!
//! Preparing a function is safe and checks what can be checked once: the
//! argument count (at compile time), the address (not null, inside the
//! address space, in an executable region of this process), the convention
//! for this host, and the 64-bit, floating-point, struct and variadic
//! declarations. The call itself is `unsafe`: the library cannot know the
//! function's real signature or what it does.
//!
//! Each host has one assembly thunk. It saves the stack pointer in a
//! callee-saved register, aligns the stack to 16 bytes, places the arguments
//! in the convention's registers and stack slots, calls, and restores the
//! stack pointer from the saved register. Caller- and callee-cleanup
//! conventions therefore leave the caller's stack exactly as it was. The
//! arguments, struct copies and struct return buffer are laid out in
//! fixed-size frames on the calling thread's stack, so a call does not
//! allocate, which matters when it is made from inside a hook.

use std::error::Error as StdError;
use std::fmt;

use memdiver::{Address, Process, ProcessAccess};

use crate::structs::{MAX_STRUCT_SIZE, StructLayout};
#[cfg(target_arch = "x86")]
use crate::types::ZERO_STRUCT;
use crate::types::{Classes, InvalidDeclaration, NO_STRUCTS, StructBytes};
use crate::{Abi, Float, MAX_ARGUMENTS};

#[cfg(target_arch = "x86")]
use crate::x86_args::{self, X86Abi, X86Error};

/// A function in the current process, prepared for raw calls with `N`
/// arguments.
///
/// `N` counts every argument, including a `thiscall` `this` (argument 0,
/// passed in `ECX`) and the two `fastcall` register arguments, exactly like
/// the remote caller. It is at most [`MAX_ARGUMENTS`]; a larger `N` does not
/// compile:
///
/// ```compile_fail
/// use memdiver_call_sys::{Abi, local::LocalFunction};
/// let _ = LocalFunction::<7>::new(memdiver::Address::new(0x1000), Abi::Auto);
/// ```
///
/// The value is plain data (`Copy`, `Send`, `Sync`): prepare a function once
/// and keep it. Calling it is [`LocalFunction::call`], or
/// [`LocalFunction::call_struct`] for a function that returns a struct.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LocalFunction<const N: usize> {
    address: usize,
    abi: Abi,
    classes: Classes,
}

impl<const N: usize> LocalFunction<N> {
    /// Prepares the function at `function` with the convention `abi`.
    ///
    /// On `x86_64` only [`Abi::Auto`] is valid: Microsoft x64 on Windows,
    /// SysV AMD64 on Linux. On `x86`, [`Abi::Auto`] means `cdecl`, and
    /// `stdcall`, `thiscall` and `fastcall` are available.
    ///
    /// The address must lie in an executable region of this process. The
    /// check reads this process's region list once; it proves the address is
    /// code, not that it is the start of a function with this signature.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::InvalidAddress`] for the null address, an
    /// address outside this process's address space, or an address that is
    /// not in an executable region; [`LocalError::Unsupported`] for a
    /// convention this host does not have; and [`LocalError::Memory`] when
    /// the region list cannot be read.
    pub fn new(function: Address, abi: impl Into<Abi>) -> Result<Self, LocalError> {
        const {
            assert!(
                N <= MAX_ARGUMENTS,
                "a local function takes at most six arguments"
            );
        }
        let abi = abi.into();
        if function.is_null() {
            return Err(LocalError::InvalidAddress {
                address: function.get(),
                reason: "the null address is not callable",
            });
        }
        let address = usize::try_from(function.get()).map_err(|_| LocalError::InvalidAddress {
            address: function.get(),
            reason: "the address does not fit in this process's address space",
        })?;
        check_abi(abi)?;
        require_executable(function)?;
        Ok(Self {
            address,
            abi,
            classes: Classes::default(),
        })
    }

    /// Declares which arguments are 64-bit.
    ///
    /// This applies only to `x86`: each listed argument occupies two 32-bit
    /// stack slots, low-order first, as the Microsoft x86 ABI requires.
    /// Register arguments (the `thiscall` `this`, the two `fastcall`
    /// arguments) cannot be wide. The list replaces any earlier 64-bit
    /// declaration and keeps the floating-point and struct ones; an empty
    /// list is valid on every host and leaves every argument 32-bit.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::InvalidArgument`] for an index that is not below
    /// `N`, that is repeated, or that is declared floating-point or a struct,
    /// and [`LocalError::Unsupported`] for a wide register argument or any
    /// declaration on `x86_64`.
    pub fn with_wide_arguments(self, indices: &[usize]) -> Result<Self, LocalError> {
        #[cfg(not(target_arch = "x86"))]
        {
            if !indices.is_empty() {
                return Err(LocalError::Unsupported {
                    reason: "64-bit argument declarations only apply to 32-bit x86",
                });
            }
        }
        let classes = self
            .classes
            .with_wide(N, indices)
            .map_err(from_declaration)?;
        self.declared(classes)
    }

    /// Declares which arguments are `float` ([`Float::F32`]) or `double`
    /// ([`Float::F64`]).
    ///
    /// A floating-point argument carries its IEEE 754 bits in its slot: an
    /// `f32` as `u64::from(x.to_bits())`, an `f64` as `x.to_bits()`. Where it
    /// goes depends on the host: on `x86` an `f32` takes one stack slot and
    /// an `f64` two, and `fastcall` passes its first two integer arguments in
    /// `ECX` and `EDX`, skipping floating-point ones; on Windows `x86_64` the
    /// first four arguments are passed in both the general and the vector
    /// register of their position; on Linux `x86_64` floating-point
    /// arguments take `XMM0` and on, in order, and integer ones the integer
    /// registers. The list replaces any earlier floating-point declaration
    /// and keeps the 64-bit and struct ones.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::InvalidArgument`] for an index that is not below
    /// `N`, that is repeated, or that is declared 64-bit or a struct, or for
    /// an `f32` among the arguments of a variadic function, and
    /// [`LocalError::Unsupported`] for a floating-point `thiscall` `this`, or
    /// for a `fastcall` declaration that moves a 64-bit argument into a
    /// register.
    pub fn with_float_arguments(self, floats: &[(usize, Float)]) -> Result<Self, LocalError> {
        let classes = self
            .classes
            .with_floats(N, floats)
            .map_err(from_declaration)?;
        self.declared(classes)
    }

    /// Declares that the function returns `float` or `double`.
    ///
    /// [`LocalFunction::call`] then returns the result's IEEE 754 bits, read
    /// from `XMM0` on `x86_64` and popped from `ST0` on `x86`: an `f32` in
    /// the low 32 bits (`f32::from_bits(result as u32)`), an `f64` in all 64
    /// (`f64::from_bits(result)`). It replaces a struct return declared
    /// before.
    #[must_use]
    pub fn with_float_return(self, float: Float) -> Self {
        Self {
            classes: self.classes.with_result(Some(float)),
            ..self
        }
    }

    /// Declares which arguments are structs passed by value, with their
    /// layouts.
    ///
    /// The slot of a struct argument holds the address of the struct in this
    /// process (`&value as *const T as u64`); the call passes a copy of its
    /// [`StructLayout::size`] bytes the way the host convention passes that
    /// struct, so the function never sees the original. The list replaces
    /// any earlier struct declaration and keeps the 64-bit and
    /// floating-point ones.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::InvalidArgument`] for an index that is not below
    /// `N`, that is repeated, or that is declared 64-bit or floating-point,
    /// and on `x86` for a struct aligned to more than eight bytes; and
    /// [`LocalError::Unsupported`] on `x86` for a struct `thiscall` `this` or
    /// any struct argument to a `fastcall` function, which MSVC and MinGW
    /// place differently.
    pub fn with_struct_arguments(
        self,
        structs: &[(usize, &StructLayout)],
    ) -> Result<Self, LocalError> {
        let classes = self
            .classes
            .with_structs(
                N,
                structs
                    .iter()
                    .map(|(index, layout)| (*index, layout.shape())),
            )
            .map_err(from_declaration)?;
        self.declared(classes)
    }

    /// Declares that the function returns a struct of `layout` by value.
    ///
    /// Call the function with [`LocalFunction::call_struct`]. The struct
    /// comes back in registers or through a hidden pointer to a buffer the
    /// call provides, as the host convention returns it. It replaces a
    /// floating-point return declared before.
    ///
    /// This is the C convention of free functions. MSVC returns a struct
    /// from a C++ member function through a hidden pointer whatever its
    /// size; call such a function with an explicit pointer argument instead.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::Unsupported`] on `x86` for a `thiscall` or
    /// `fastcall` function and for a struct that holds a single `float` or
    /// `double`, which MSVC and MinGW return differently. On `x86` a 1, 2, 4
    /// or 8-byte struct is read from `EDX:EAX` by its size, as MSVC returns
    /// it; MinGW GCC returns some of them in memory (for example one with a
    /// 3- or 6-byte array field), which a layout of scalar fields cannot
    /// express.
    pub fn with_struct_return(self, layout: &StructLayout) -> Result<Self, LocalError> {
        let classes = self.classes.with_struct_result(layout.shape());
        self.declared(classes)
    }

    /// Declares that the function is variadic, with `fixed` named
    /// parameters before the `...`.
    ///
    /// The arguments from index `fixed` on are the variadic ones. C passes a
    /// `float` through `...` as a `double`, so such an argument must be
    /// declared [`Float::F64`]. On Linux `x86_64`, `AL` always holds the
    /// number of vector registers used, as a variadic callee needs; on
    /// Windows `x86_64` every floating-point value among the first four is
    /// also in its general register. On `x86` a variadic function must be
    /// `cdecl`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::InvalidArgument`] when `fixed` is larger than
    /// `N` or a variadic argument is declared [`Float::F32`], and
    /// [`LocalError::Unsupported`] on `x86` for a convention other than
    /// `cdecl`.
    pub fn with_variadic(self, fixed: usize) -> Result<Self, LocalError> {
        let classes = self
            .classes
            .with_variadic(N, fixed)
            .map_err(from_declaration)?;
        self.declared(classes)
    }

    /// Returns the function with `classes`, once the convention can place
    /// them.
    fn declared(self, classes: Classes) -> Result<Self, LocalError> {
        // A layout of zeros refuses what `x86` cannot place now rather than
        // at every call.
        #[cfg(target_arch = "x86")]
        x86_args::build(
            X86Abi::from(self.abi),
            &[0; N],
            &classes,
            &zero_structs(&classes),
        )
        .map_err(from_x86)?;
        Ok(Self { classes, ..self })
    }

    /// Returns the function address.
    #[must_use]
    pub fn address(&self) -> Address {
        Address::new(self.address as u64)
    }

    /// Returns the calling convention the function was prepared with.
    #[must_use]
    pub fn abi(&self) -> Abi {
        self.abi
    }

    /// Calls the function on the current thread and returns its raw result.
    ///
    /// The result is `RAX` on `x86_64` and `EDX:EAX` on `x86`, or the bits of
    /// a declared floating-point return ([`LocalFunction::with_float_return`]).
    /// Only the bits of the function's return type are defined: cast the
    /// result to that type, as with the remote caller.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::InvalidArgument`] when an `f32` argument does
    /// not fit in 32 bits, on `x86` when an integer argument that is not
    /// declared wide does not, and when a struct argument's slot is 0;
    /// [`LocalError::Unsupported`] when a struct return is declared (use
    /// [`LocalFunction::call_struct`]). Nothing is called then.
    ///
    /// # Safety
    ///
    /// The library checked only that the address is code. The caller must
    /// guarantee all of the following:
    ///
    /// - The address is the entry of a function with the prepared
    ///   convention that takes exactly `N` arguments, integers or pointers
    ///   except the ones declared 64-bit, floating-point or structs, and that
    ///   returns what was declared: an integer, a pointer or nothing, or the
    ///   declared floating-point type. It is variadic exactly when declared
    ///   so, with the declared number of named parameters. A wrong return
    ///   declaration on `x86` unbalances the `x87` register stack.
    /// - Every struct layout matches the function's struct type, and the
    ///   slot of each struct argument holds the address of
    ///   [`StructLayout::size`] readable bytes in this process.
    /// - Every argument is valid for that function: each pointer refers to
    ///   memory the function may access as it does, for as long as it does.
    /// - The function's own requirements hold on this thread: the thread it
    ///   must run on, the locks it takes or expects held, and re-entrancy.
    /// - The function returns normally. It must not unwind through this call
    ///   (C++ exception, Windows structured-exception unwind, `longjmp`) and
    ///   must not end the thread.
    /// - Its stack use fits in the calling thread's stack.
    pub unsafe fn call(&self, arguments: [u64; N]) -> Result<u64, LocalError> {
        if self.classes.struct_result().is_some() {
            return Err(LocalError::Unsupported {
                reason: "a function declared to return a struct is called with call_struct",
            });
        }
        // SAFETY: the caller guarantees this method's contract, which is the
        // contract of `invoke`; no struct return is declared, so the result
        // buffer stays empty.
        unsafe { self.invoke(arguments, &mut []) }
    }

    /// Calls a function declared with [`LocalFunction::with_struct_return`]
    /// and writes the struct it returns into `result`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::Unsupported`] when no struct return is declared,
    /// [`LocalError::InvalidArgument`] when `result` is not exactly the size
    /// of the declared struct, and the errors of [`LocalFunction::call`].
    /// Nothing is called then.
    ///
    /// # Safety
    ///
    /// The contract of [`LocalFunction::call`], with the function returning
    /// a struct of the declared layout.
    pub unsafe fn call_struct(
        &self,
        arguments: [u64; N],
        result: &mut [u8],
    ) -> Result<(), LocalError> {
        let Some(shape) = self.classes.struct_result() else {
            return Err(LocalError::Unsupported {
                reason: "call_struct needs a declared struct return",
            });
        };
        if result.len() != shape.size {
            return Err(LocalError::InvalidArgument {
                index: N,
                reason: "the result buffer must be exactly the size of the declared struct return",
            });
        }
        // SAFETY: the caller guarantees this method's contract, which is the
        // contract of `invoke`; `result` is the size of the declared return.
        unsafe { self.invoke(arguments, result) }.map(|_| ())
    }

    /// Places the arguments, calls the function and returns the raw result,
    /// or 0 with the struct return written into `result`.
    ///
    /// # Safety
    ///
    /// The contract of [`LocalFunction::call`]; `result` is exactly the size
    /// of a declared struct return, or empty without one.
    unsafe fn invoke(&self, arguments: [u64; N], result: &mut [u8]) -> Result<u64, LocalError> {
        // SAFETY: the caller guarantees that each struct slot holds the
        // address of the struct's bytes in this process.
        let structs = unsafe { struct_arguments(&self.classes, &arguments) }?;
        #[cfg(target_arch = "x86")]
        {
            let mut layout =
                x86_args::build(X86Abi::from(self.abi), &arguments, &self.classes, &structs)
                    .map_err(from_x86)?;
            // SAFETY: the caller guarantees this method's contract for the
            // prepared address and convention; `layout` places these
            // arguments for that convention, the return kind is the declared
            // one, and `result` is the size of a declared struct return or
            // empty without one.
            let raw =
                unsafe { thunk::invoke(self.address, &mut layout, self.classes.result(), result) };
            Ok(raw)
        }
        #[cfg(target_arch = "x86_64")]
        {
            self.classes
                .check_f32(&arguments)
                .map_err(from_declaration)?;
            #[cfg(windows)]
            {
                let placed = crate::win64_args::Win64::place(&arguments, &self.classes, &structs);
                // SAFETY: the caller guarantees this method's contract for
                // the prepared address; the convention is the platform
                // default and `placed` holds its positions, struct copies
                // included.
                let raw = unsafe {
                    thunk::invoke(
                        self.address,
                        placed,
                        &structs,
                        self.classes.result().is_some(),
                        result,
                    )
                };
                Ok(self.classes.mask_result(raw))
            }
            #[cfg(not(windows))]
            {
                let split = self.classes.sysv(&arguments, &structs);
                // SAFETY: as above; `split` assigns the arguments to the
                // SysV registers and stack by their declared classes.
                let raw = unsafe {
                    thunk::invoke(
                        self.address,
                        split,
                        self.classes.result().is_some(),
                        self.classes.struct_result(),
                        result,
                    )
                };
                Ok(self.classes.mask_result(raw))
            }
        }
    }
}

/// Returns the bytes of each struct argument from the address in its slot.
///
/// # Safety
///
/// Each struct argument's slot holds the address of at least its size in
/// readable bytes of this process, which stay valid and unchanged for the
/// lifetime `'a` the caller chooses: the duration of one call.
unsafe fn struct_arguments<'a>(
    classes: &Classes,
    arguments: &[u64],
) -> Result<StructBytes<'a>, LocalError> {
    let mut structs: StructBytes<'a> = NO_STRUCTS;
    for (index, (slot, value)) in structs.iter_mut().zip(arguments).enumerate() {
        if let Some(shape) = classes.class(index).shape() {
            if *value == 0 {
                return Err(LocalError::InvalidArgument {
                    index,
                    reason: "the slot of a struct argument holds the address of the struct",
                });
            }
            let pointer = usize::try_from(*value).map_err(|_| LocalError::InvalidArgument {
                index,
                reason: "the address does not fit in this process's address space",
            })? as *const u8;
            // SAFETY: the caller guarantees `shape.size` readable bytes at
            // this non-null address for the duration of the call; a byte
            // slice has no alignment requirement.
            *slot = unsafe { core::slice::from_raw_parts(pointer, shape.size) };
        }
    }
    Ok(structs)
}

/// Zero bytes of each declared struct's size, to check a declaration with.
#[cfg(target_arch = "x86")]
fn zero_structs(classes: &Classes) -> StructBytes<'static> {
    let mut structs = NO_STRUCTS;
    for (index, slot) in structs.iter_mut().enumerate() {
        if let Some(shape) = classes.class(index).shape() {
            *slot = ZERO_STRUCT.get(..shape.size).unwrap_or(&ZERO_STRUCT);
        }
    }
    structs
}

/// A buffer a struct is returned through, aligned for any struct.
#[repr(C, align(16))]
struct ReturnBuffer([u8; MAX_STRUCT_SIZE]);

/// Why an in-process call was refused.
///
/// `memdiver-call` converts it into its own `Error` with `From`, so `?`
/// works in code that returns `memdiver_call::Error`.
#[derive(Debug)]
#[non_exhaustive]
pub enum LocalError {
    /// This host does not support the requested convention or declaration.
    Unsupported {
        /// Why it is unsupported.
        reason: &'static str,
    },
    /// The function address is not usable.
    InvalidAddress {
        /// Address that was rejected.
        address: u64,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// An argument value or declaration is not usable.
    InvalidArgument {
        /// Zero-based argument index.
        index: usize,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// Reading this process's regions through `memdiver` failed.
    Memory {
        /// `memdiver` operation that failed.
        operation: &'static str,
        /// Underlying error.
        source: Box<dyn StdError + Send + Sync>,
    },
}

impl fmt::Display for LocalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported { reason } => write!(f, "local call is unsupported: {reason}"),
            Self::InvalidAddress { address, reason } => {
                write!(f, "invalid address {address:#x}: {reason}")
            }
            Self::InvalidArgument { index, reason } => {
                write!(f, "invalid argument {index}: {reason}")
            }
            Self::Memory { operation, source } => write!(f, "{operation} failed: {source}"),
        }
    }
}

impl StdError for LocalError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Memory { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

/// Refuses a convention this host does not have.
fn check_abi(abi: Abi) -> Result<(), LocalError> {
    #[cfg(target_arch = "x86_64")]
    {
        if abi != Abi::Auto {
            return Err(LocalError::Unsupported {
                reason: "only the platform default convention (Auto) applies to x86_64",
            });
        }
    }
    #[cfg(target_arch = "x86")]
    {
        let _ = abi;
    }
    Ok(())
}

/// Verifies that `function` is in an executable region of this process.
fn require_executable(function: Address) -> Result<(), LocalError> {
    let process =
        Process::open_with(std::process::id(), ProcessAccess::ReadOnly).map_err(|source| {
            LocalError::Memory {
                operation: "Process::open_with",
                source: Box::new(source),
            }
        })?;
    let region = process
        .region_at(function)
        .map_err(|source| LocalError::Memory {
            operation: "Process::region_at",
            source: Box::new(source),
        })?;
    match region {
        Some(region) if region.is_executable() => Ok(()),
        Some(_) => Err(LocalError::InvalidAddress {
            address: function.get(),
            reason: "the address is not in an executable region",
        }),
        None => Err(LocalError::InvalidAddress {
            address: function.get(),
            reason: "the address is not in a live region",
        }),
    }
}

/// Maps an unusable declaration to the local error.
fn from_declaration(error: InvalidDeclaration) -> LocalError {
    LocalError::InvalidArgument {
        index: error.index,
        reason: error.reason,
    }
}

/// Maps a 32-bit layout failure to the local error.
#[cfg(target_arch = "x86")]
fn from_x86(error: X86Error) -> LocalError {
    match error {
        X86Error::NarrowValue(index) => LocalError::InvalidArgument {
            index,
            reason: "the value does not fit in a 32-bit argument slot",
        },
        X86Error::NarrowFloat(index) => from_declaration(crate::types::f32_too_wide(index)),
        X86Error::Count(index) => LocalError::InvalidArgument {
            index,
            reason: "at most six arguments are supported",
        },
        X86Error::StructAlign(index) => LocalError::InvalidArgument {
            index,
            reason: x86_args::STRUCT_ALIGN,
        },
        other => LocalError::Unsupported {
            reason: other.unsupported_reason(),
        },
    }
}

/// The 32-bit thunk: every x86 convention through one stack-restoring call.
#[cfg(target_arch = "x86")]
mod thunk {
    use core::arch::asm;
    use core::mem::offset_of;

    use super::ReturnBuffer;
    use crate::Float;
    use crate::structs::{MAX_STRUCT_SIZE, store_low};
    use crate::x86_args::{MAX_STACK_SLOTS, X86Layout};

    /// `Frame::kind` for an integer return.
    const INTEGER: u32 = 0;
    /// `Frame::kind` for a `float` return.
    const F32: u32 = 1;
    /// `Frame::kind` for a `double` return.
    const F64: u32 = 2;

    /// What the thunk reads, and the floating-point result it writes, at
    /// fixed offsets. The stack image comes last so that its size does not
    /// move the other fields.
    #[repr(C)]
    struct Frame {
        function: u32,
        ecx: u32,
        edx: u32,
        count: u32,
        padding: u32,
        kind: u32,
        float: [u32; 2],
        stack: [u32; MAX_STACK_SLOTS],
    }

    // The assembly below addresses these fields by offset.
    const _: () = {
        assert!(offset_of!(Frame, function) == 0);
        assert!(offset_of!(Frame, ecx) == 4);
        assert!(offset_of!(Frame, edx) == 8);
        assert!(offset_of!(Frame, count) == 12);
        assert!(offset_of!(Frame, padding) == 16);
        assert!(offset_of!(Frame, kind) == 20);
        assert!(offset_of!(Frame, float) == 24);
        assert!(offset_of!(Frame, stack) == 32);
        assert!(INTEGER == 0 && F32 == 1 && F64 == 2);
    };

    /// Calls `function` with `layout` and returns `EDX:EAX`, or the bits of
    /// the `result` popped from `ST0`. A struct return (a non-empty `buffer`)
    /// is written into `buffer`, from `EDX:EAX` or through the hidden
    /// pointer, which this function points at its own return buffer.
    ///
    /// # Safety
    ///
    /// The contract of [`super::LocalFunction::call`] holds for `function`,
    /// the arguments `layout` places, and the return type `result`; `buffer`
    /// is the size of a declared struct return, or empty without one.
    pub(super) unsafe fn invoke(
        function: usize,
        layout: &mut X86Layout,
        result: Option<Float>,
        buffer: &mut [u8],
    ) -> u64 {
        let mut returned = ReturnBuffer([0; MAX_STRUCT_SIZE]);
        layout.set_hidden(returned.0.as_mut_ptr() as usize as u32);
        let stack = layout.stack();
        let count = stack.len();
        let mut frame = Frame {
            function: function as u32,
            ecx: layout.ecx.unwrap_or(0),
            edx: layout.edx.unwrap_or(0),
            count: count as u32,
            // Bytes below the 16-byte boundary so that ESP is 16-byte
            // aligned again once the arguments are pushed.
            padding: ((4 - count % 4) % 4 * 4) as u32,
            kind: match result {
                None => INTEGER,
                Some(Float::F32) => F32,
                Some(Float::F64) => F64,
            },
            float: [0; 2],
            stack: [0; MAX_STACK_SLOTS],
        };
        for (slot, value) in frame.stack.iter_mut().zip(stack) {
            *slot = *value;
        }
        let low: u32;
        let high: u32;
        // SAFETY: the caller guarantees the function contract. The thunk
        // saves ESP in EDI and the frame pointer in EBX, which every x86
        // convention preserves across the call, and restores ESP afterwards,
        // so caller- and callee-cleanup conventions leave ESP as it was. The
        // pushes stay below the stack pointer the block was entered with;
        // `frame` and `returned` live above it. EAX holds the frame pointer
        // until the call reads the target from it. A floating-point result
        // is popped from ST0 into `frame.float`, which leaves the x87 stack
        // empty again; the function writes a struct returned in memory
        // into `returned`, whose address the hidden first stack slot holds;
        // the block writes no other memory.
        unsafe {
            asm!(
                "mov ebx, eax",
                "mov edi, esp",
                "and esp, -16",
                "sub esp, dword ptr [eax + 16]",
                "mov ecx, dword ptr [eax + 12]",
                "test ecx, ecx",
                "jz 3f",
                "2:",
                "push dword ptr [eax + ecx*4 + 28]",
                "dec ecx",
                "jnz 2b",
                "3:",
                "mov ecx, dword ptr [eax + 4]",
                "mov edx, dword ptr [eax + 8]",
                "call dword ptr [eax]",
                "mov esp, edi",
                "mov ecx, dword ptr [ebx + 20]",
                "cmp ecx, 1",
                "je 4f",
                "cmp ecx, 2",
                "jne 5f",
                "fstp qword ptr [ebx + 24]",
                "jmp 5f",
                "4:",
                "fstp dword ptr [ebx + 24]",
                "5:",
                inout("eax") &raw mut frame => low,
                lateout("edx") high,
                out("ebx") _,
                out("edi") _,
                clobber_abi("C"),
            );
        }
        let integer = (u64::from(high) << 32) | u64::from(low);
        if !buffer.is_empty() {
            if layout.hidden {
                if let Some(bytes) = returned.0.get(..buffer.len()) {
                    buffer.copy_from_slice(bytes);
                }
            } else {
                store_low(buffer, integer);
            }
            return 0;
        }
        match result {
            None => integer,
            Some(Float::F32) => u64::from(frame.float[0]),
            Some(Float::F64) => (u64::from(frame.float[1]) << 32) | u64::from(frame.float[0]),
        }
    }
}

/// The 64-bit thunks: the platform convention with register and stack
/// arguments.
#[cfg(target_arch = "x86_64")]
mod thunk {
    use core::arch::asm;
    use core::mem::offset_of;

    use super::ReturnBuffer;
    use crate::structs::MAX_STRUCT_SIZE;
    #[cfg(windows)]
    use crate::structs::store_low;
    #[cfg(not(windows))]
    use crate::structs::{Shape, store_sysv};
    #[cfg(windows)]
    use crate::types::StructBytes;
    #[cfg(not(windows))]
    use crate::types::{MAX_SYSV_STACK, SYSV_INTEGER_REGISTERS, SYSV_VECTOR_REGISTERS, SysV};
    #[cfg(windows)]
    use crate::win64_args::{MAX_COPY_AREA, MAX_POSITIONS, Win64};

    /// The struct copies of a Microsoft x64 call, aligned to 16 bytes as the
    /// convention requires.
    #[cfg(windows)]
    #[repr(C, align(16))]
    struct CopyArea([u8; MAX_COPY_AREA]);

    /// What the Microsoft x64 thunk reads, at fixed offsets.
    #[cfg(windows)]
    #[repr(C)]
    struct Frame {
        function: u64,
        positions: [u64; MAX_POSITIONS],
    }

    // The assembly below addresses these fields by offset.
    #[cfg(windows)]
    const _: () = {
        assert!(offset_of!(Frame, function) == 0);
        assert!(offset_of!(Frame, positions) == 8);
        assert!(MAX_POSITIONS == 7);
    };

    /// Calls `function` with the positions `placed` holds and returns
    /// `RAX`, or the low 64 bits of `XMM0` when `vector_result` is set. A
    /// struct return (a non-empty `buffer`) is written into `buffer`, from
    /// `RAX` or through the hidden pointer, which this function points at
    /// its own return buffer; the copies of struct arguments live in a copy
    /// area of this function.
    ///
    /// # Safety
    ///
    /// The contract of [`super::LocalFunction::call`] holds for `function`
    /// and the arguments `placed` holds, with `structs` the bytes of every
    /// struct argument; `buffer` is the size of a declared struct return, or
    /// empty without one.
    #[cfg(windows)]
    pub(super) unsafe fn invoke(
        function: usize,
        mut placed: Win64,
        structs: &StructBytes<'_>,
        vector_result: bool,
        buffer: &mut [u8],
    ) -> u64 {
        let mut copies = CopyArea([0; MAX_COPY_AREA]);
        let mut returned = ReturnBuffer([0; MAX_STRUCT_SIZE]);
        placed.write_copies(structs, &mut copies.0);
        placed.bind(
            copies.0.as_mut_ptr() as usize as u64,
            returned.0.as_mut_ptr() as usize as u64,
        );
        let mut frame = Frame {
            function: function as u64,
            positions: [0; MAX_POSITIONS],
        };
        for (slot, value) in frame.positions.iter_mut().zip(placed.positions()) {
            *slot = *value;
        }
        let integer: u64;
        let vector: u64;
        // SAFETY: the caller guarantees the function contract. The thunk
        // saves RSP in R12, which the convention preserves across the call,
        // aligns RSP to 16 bytes for the call, and restores it afterwards.
        // Four register positions, each in both its general and its vector
        // register so that an integer and a floating-point parameter both
        // find it, 32 bytes of shadow space, then positions 5 to 7 on the
        // stack; all of it below the stack pointer the block was entered
        // with. R11 holds the frame pointer until the call reads the target
        // from it. The function may write the struct copies in `copies` and
        // a struct returned in memory into `returned`; both outlive the call.
        unsafe {
            asm!(
                "mov r12, rsp",
                "and rsp, -16",
                "sub rsp, 64",
                "mov rax, qword ptr [r11 + 40]",
                "mov qword ptr [rsp + 32], rax",
                "mov rax, qword ptr [r11 + 48]",
                "mov qword ptr [rsp + 40], rax",
                "mov rax, qword ptr [r11 + 56]",
                "mov qword ptr [rsp + 48], rax",
                "mov rcx, qword ptr [r11 + 8]",
                "mov rdx, qword ptr [r11 + 16]",
                "mov r8, qword ptr [r11 + 24]",
                "mov r9, qword ptr [r11 + 32]",
                "movq xmm0, rcx",
                "movq xmm1, rdx",
                "movq xmm2, r8",
                "movq xmm3, r9",
                "call qword ptr [r11]",
                "mov rsp, r12",
                in("r11") &raw mut frame,
                lateout("rax") integer,
                lateout("xmm0") vector,
                out("r12") _,
                clobber_abi("C"),
            );
        }
        if !buffer.is_empty() {
            if placed.hidden {
                if let Some(bytes) = returned.0.get(..buffer.len()) {
                    buffer.copy_from_slice(bytes);
                }
            } else {
                store_low(buffer, integer);
            }
            return 0;
        }
        if vector_result { vector } else { integer }
    }

    /// What the SysV AMD64 thunk reads, at fixed offsets. The stack image
    /// comes last so that its size does not move the other fields.
    #[cfg(not(windows))]
    #[repr(C)]
    struct Frame {
        function: u64,
        integers: [u64; SYSV_INTEGER_REGISTERS],
        vectors: [u64; SYSV_VECTOR_REGISTERS],
        count: u64,
        stack_len: u64,
        stack: [u64; MAX_SYSV_STACK],
    }

    // The assembly below addresses these fields by offset.
    #[cfg(not(windows))]
    const _: () = {
        assert!(offset_of!(Frame, function) == 0);
        assert!(offset_of!(Frame, integers) == 8);
        assert!(offset_of!(Frame, vectors) == 56);
        assert!(offset_of!(Frame, count) == 120);
        assert!(offset_of!(Frame, stack_len) == 128);
        assert!(offset_of!(Frame, stack) == 136);
        assert!(SYSV_INTEGER_REGISTERS == 6 && SYSV_VECTOR_REGISTERS == 8);
    };

    /// Calls `function` with the SysV assignment `split` and returns `RAX`,
    /// or the low 64 bits of `XMM0` when `vector_result` is set. A struct
    /// return of `struct_result`'s shape is written into `buffer`, from
    /// `RAX`/`RDX`/`XMM0`/`XMM1` by its eightbyte classes or through the
    /// hidden pointer, which this function points at its own return buffer.
    ///
    /// # Safety
    ///
    /// The contract of [`super::LocalFunction::call`] holds for `function`
    /// and the arguments `split` assigns; `buffer` is the size of a declared
    /// struct return, or empty without one.
    #[cfg(not(windows))]
    pub(super) unsafe fn invoke(
        function: usize,
        mut split: SysV,
        vector_result: bool,
        struct_result: Option<Shape>,
        buffer: &mut [u8],
    ) -> u64 {
        let mut returned = ReturnBuffer([0; MAX_STRUCT_SIZE]);
        split.set_hidden(returned.0.as_mut_ptr() as usize as u64);
        let stack = split.stack();
        let mut frame = Frame {
            function: function as u64,
            integers: split.integers,
            vectors: split.xmm,
            count: split.vectors as u64,
            stack_len: stack.len() as u64,
            stack: [0; MAX_SYSV_STACK],
        };
        for (slot, value) in frame.stack.iter_mut().zip(stack) {
            *slot = *value;
        }
        let integer: u64;
        let integer_high: u64;
        let vector: u64;
        let vector_high: u64;
        // SAFETY: the caller guarantees the function contract. The thunk
        // saves RSP in R12, which the convention preserves across the call,
        // aligns RSP to 16 bytes, pushes the stack image from its last
        // eightbyte down (one eightbyte of padding first when their number
        // is odd, so RSP is 16-byte aligned at the call and the image starts
        // there), and restores RSP afterwards. Six integer and eight vector
        // registers, and AL holding the number of vector registers used, as
        // a variadic callee needs. All of it is below the stack pointer the
        // block was entered with, and the block is not `nostack`, so the
        // compiler keeps nothing in the red zone across it. R11 holds the
        // frame pointer until the call reads the target from it. The
        // function may write a struct returned in memory into `returned`,
        // which outlives the call.
        unsafe {
            asm!(
                "mov r12, rsp",
                "and rsp, -16",
                "mov rcx, qword ptr [r11 + 128]",
                "test cl, 1",
                "jz 2f",
                "sub rsp, 8",
                "2:",
                "test rcx, rcx",
                "jz 4f",
                "3:",
                "push qword ptr [r11 + rcx*8 + 128]",
                "dec rcx",
                "jnz 3b",
                "4:",
                "mov rdi, qword ptr [r11 + 8]",
                "mov rsi, qword ptr [r11 + 16]",
                "mov rdx, qword ptr [r11 + 24]",
                "mov rcx, qword ptr [r11 + 32]",
                "mov r8, qword ptr [r11 + 40]",
                "mov r9, qword ptr [r11 + 48]",
                "movq xmm0, qword ptr [r11 + 56]",
                "movq xmm1, qword ptr [r11 + 64]",
                "movq xmm2, qword ptr [r11 + 72]",
                "movq xmm3, qword ptr [r11 + 80]",
                "movq xmm4, qword ptr [r11 + 88]",
                "movq xmm5, qword ptr [r11 + 96]",
                "movq xmm6, qword ptr [r11 + 104]",
                "movq xmm7, qword ptr [r11 + 112]",
                "mov rax, qword ptr [r11 + 120]",
                "call qword ptr [r11]",
                "mov rsp, r12",
                in("r11") &raw mut frame,
                lateout("rax") integer,
                lateout("rdx") integer_high,
                lateout("xmm0") vector,
                lateout("xmm1") vector_high,
                out("r12") _,
                clobber_abi("C"),
            );
        }
        if let Some(shape) = struct_result {
            match shape.sysv {
                Some(classes) => store_sysv(
                    buffer,
                    classes,
                    [integer, integer_high],
                    [vector, vector_high],
                ),
                None => {
                    if let Some(bytes) = returned.0.get(..buffer.len()) {
                        buffer.copy_from_slice(bytes);
                    }
                }
            }
            return 0;
        }
        if vector_result { vector } else { integer }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A static that is data, not code.
    static DATA: u64 = 0x1234;

    extern "C" fn answer() -> u64 {
        42
    }

    #[test]
    fn the_null_address_is_refused() {
        assert!(matches!(
            LocalFunction::<0>::new(Address::new(0), Abi::Auto),
            Err(LocalError::InvalidAddress { address: 0, .. })
        ));
    }

    #[test]
    fn data_is_not_callable() {
        let address = Address::new(&raw const DATA as usize as u64);
        assert!(matches!(
            LocalFunction::<0>::new(address, Abi::Auto),
            Err(LocalError::InvalidAddress { reason, .. }) if reason.contains("executable")
        ));
    }

    #[test]
    fn code_is_prepared_and_keeps_its_address() {
        let address = Address::new(answer as extern "C" fn() -> u64 as usize as u64);
        let function = LocalFunction::<0>::new(address, Abi::Auto).expect("prepare");
        assert_eq!(function.address(), address);
        assert_eq!(function.abi(), Abi::Auto);
        assert_eq!(function.with_wide_arguments(&[]).expect("empty"), function);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_64_has_only_the_default_convention_and_no_wide_arguments() {
        let address = Address::new(answer as extern "C" fn() -> u64 as usize as u64);
        for abi in [Abi::Cdecl, Abi::Stdcall, Abi::Thiscall, Abi::Fastcall] {
            assert!(matches!(
                LocalFunction::<1>::new(address, abi),
                Err(LocalError::Unsupported { .. })
            ));
        }
        let function = LocalFunction::<1>::new(address, Abi::Auto).expect("prepare");
        assert!(matches!(
            function.with_wide_arguments(&[0]),
            Err(LocalError::Unsupported { .. })
        ));
    }

    #[cfg(target_arch = "x86")]
    #[test]
    fn x86_wide_declarations_are_validated() {
        let address = Address::new(answer as extern "C" fn() -> u64 as usize as u64);
        let cdecl = LocalFunction::<2>::new(address, Abi::Cdecl).expect("prepare");
        assert!(matches!(
            cdecl.with_wide_arguments(&[2]),
            Err(LocalError::InvalidArgument { index: 2, .. })
        ));
        assert!(matches!(
            cdecl.with_wide_arguments(&[1, 1]),
            Err(LocalError::InvalidArgument { index: 1, .. })
        ));
        let thiscall = LocalFunction::<2>::new(address, Abi::Thiscall).expect("prepare");
        assert!(matches!(
            thiscall.with_wide_arguments(&[0]),
            Err(LocalError::Unsupported { .. })
        ));
        let fastcall = LocalFunction::<3>::new(address, Abi::Fastcall).expect("prepare");
        assert!(matches!(
            fastcall.with_wide_arguments(&[1]),
            Err(LocalError::Unsupported { .. })
        ));
        assert!(fastcall.with_wide_arguments(&[2]).is_ok());
    }

    #[test]
    fn errors_name_the_cause() {
        let error = LocalError::InvalidArgument {
            index: 3,
            reason: "the value does not fit in a 32-bit argument slot",
        };
        assert_eq!(
            error.to_string(),
            "invalid argument 3: the value does not fit in a 32-bit argument slot"
        );
        assert!(error.source().is_none());
    }

    use crate::structs::Scalar;

    /// `struct Pair { int32_t a; int32_t b; }`
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Pair {
        a: i32,
        b: i32,
    }

    /// `struct Triple { int32_t a, b, c; }`: returned in memory on `x86` and
    /// Windows `x86_64`, in registers on Linux `x86_64`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Triple {
        a: i32,
        b: i32,
        c: i32,
    }

    /// `struct Big { int64_t v[5]; }`: in memory everywhere.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Big {
        v: [i64; 5],
    }

    fn pair_layout() -> StructLayout {
        StructLayout::new(8, 4, &[(0, Scalar::I32), (4, Scalar::I32)]).expect("layout")
    }

    fn triple_layout() -> StructLayout {
        StructLayout::new(
            12,
            4,
            &[(0, Scalar::I32), (4, Scalar::I32), (8, Scalar::I32)],
        )
        .expect("layout")
    }

    fn big_layout() -> StructLayout {
        let fields: Vec<(usize, Scalar)> = (0..5).map(|index| (index * 8, Scalar::I64)).collect();
        StructLayout::new(40, 8, &fields).expect("layout")
    }

    extern "C" fn mix(weight: i32, pair: Pair, big: Big, triple: Triple) -> i64 {
        i64::from(weight)
            + i64::from(pair.a) * 10
            + i64::from(pair.b) * 100
            + big.v.iter().sum::<i64>() * 1000
            + i64::from(triple.a + triple.b + triple.c) * 1_000_000
    }

    extern "C" fn make_triple(a: i32, scale: i32) -> Triple {
        Triple {
            a,
            b: a * scale,
            c: a * scale * scale,
        }
    }

    extern "C" fn make_big(seed: i32) -> Big {
        let seed = i64::from(seed);
        Big {
            v: [seed, seed + 1, seed + 2, seed + 3, seed + 4],
        }
    }

    extern "C" fn swap(pair: Pair) -> Pair {
        Pair {
            a: pair.b,
            b: pair.a,
        }
    }

    fn address_of(pointer: *const ()) -> Address {
        Address::new(pointer as usize as u64)
    }

    fn bytes_of<T: Copy>(value: &T) -> &[u8] {
        // SAFETY: `T` is a `repr(C)` struct of integers without padding.
        unsafe { core::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
    }

    #[test]
    fn struct_arguments_are_passed_by_value() {
        let function = LocalFunction::<4>::new(address_of(mix as *const ()), Abi::Auto)
            .and_then(|function| {
                function.with_struct_arguments(&[
                    (1, &pair_layout()),
                    (2, &big_layout()),
                    (3, &triple_layout()),
                ])
            })
            .expect("prepare");
        let pair = Pair { a: 2, b: 3 };
        let big = Big { v: [1, 2, 3, 4, 5] };
        let triple = Triple { a: 7, b: 8, c: 9 };
        // SAFETY: the declarations match `mix`, and each struct slot holds
        // the address of a live value of the declared layout.
        let result = unsafe {
            function.call([
                5,
                &raw const pair as usize as u64,
                &raw const big as usize as u64,
                &raw const triple as usize as u64,
            ])
        }
        .expect("call");
        assert_eq!(result as i64, 5 + 20 + 300 + 15_000 + 24_000_000);
        assert_eq!(big, Big { v: [1, 2, 3, 4, 5] }, "the callee got a copy");
    }

    #[test]
    fn struct_returns_come_back_from_registers_or_memory() {
        let triple = LocalFunction::<2>::new(address_of(make_triple as *const ()), Abi::Auto)
            .and_then(|function| function.with_struct_return(&triple_layout()))
            .expect("prepare");
        let mut result = [0u8; 12];
        // SAFETY: `make_triple` takes two integers and returns a `Triple`.
        unsafe { triple.call_struct([3, 2], &mut result) }.expect("call");
        assert_eq!(result, bytes_of(&Triple { a: 3, b: 6, c: 12 }));

        let big = LocalFunction::<1>::new(address_of(make_big as *const ()), Abi::Auto)
            .and_then(|function| function.with_struct_return(&big_layout()))
            .expect("prepare");
        let mut result = [0u8; 40];
        // SAFETY: `make_big` takes an integer and returns a `Big`.
        unsafe { big.call_struct([10], &mut result) }.expect("call");
        assert_eq!(result, bytes_of(&make_big(10)));

        let swap = LocalFunction::<1>::new(address_of(swap as *const ()), Abi::Auto)
            .and_then(|function| function.with_struct_arguments(&[(0, &pair_layout())]))
            .and_then(|function| function.with_struct_return(&pair_layout()))
            .expect("prepare");
        let pair = Pair { a: -1, b: 9 };
        let mut result = [0u8; 8];
        // SAFETY: `swap` takes and returns a `Pair`; the slot holds the
        // address of one.
        unsafe { swap.call_struct([&raw const pair as usize as u64], &mut result) }.expect("call");
        assert_eq!(result, bytes_of(&Pair { a: 9, b: -1 }));
    }

    /// `struct Vec2 { float x, y; }`: two floats, one SSE eightbyte on Linux
    /// `x86_64`, an integer on Windows `x86_64`, `EDX:EAX` on `x86`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Vec2 {
        x: f32,
        y: f32,
    }

    /// `struct Mixed { double d; int32_t i; }`: an SSE and an integer
    /// eightbyte on Linux `x86_64`, by pointer on Windows `x86_64`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Mixed {
        d: f64,
        i: i32,
    }

    extern "C" fn scale(vector: Vec2, factor: f64, mixed: Mixed) -> Vec2 {
        let factor = factor * mixed.d + f64::from(mixed.i);
        Vec2 {
            x: (f64::from(vector.x) * factor) as f32,
            y: (f64::from(vector.y) * factor) as f32,
        }
    }

    #[test]
    fn float_structs_mix_with_floating_point_arguments() {
        let vec2 = StructLayout::new(8, 4, &[(0, Scalar::F32), (4, Scalar::F32)]).expect("layout");
        let mixed_layout =
            StructLayout::new(16, 8, &[(0, Scalar::F64), (8, Scalar::I32)]).expect("layout");
        let function = LocalFunction::<3>::new(address_of(scale as *const ()), Abi::Auto)
            .and_then(|function| function.with_struct_arguments(&[(0, &vec2), (2, &mixed_layout)]))
            .and_then(|function| function.with_float_arguments(&[(1, Float::F64)]))
            .and_then(|function| function.with_struct_return(&vec2))
            .expect("prepare");
        let vector = Vec2 { x: 1.5, y: -2.0 };
        let mixed = Mixed { d: 2.0, i: 1 };
        let mut result = [0u8; 8];
        // SAFETY: the declarations match `scale`; the struct slots hold the
        // addresses of live values of the declared layouts.
        unsafe {
            function.call_struct(
                [
                    &raw const vector as usize as u64,
                    3.0f64.to_bits(),
                    &raw const mixed as usize as u64,
                ],
                &mut result,
            )
        }
        .expect("call");
        assert_eq!(result, bytes_of(&Vec2 { x: 10.5, y: -14.0 }));
    }

    #[test]
    fn variadic_functions_receive_integers_doubles_and_pointers() {
        unsafe extern "C" {
            fn sprintf(buffer: *mut u8, format: *const u8, ...) -> i32;
        }
        let address = sprintf as unsafe extern "C" fn(*mut u8, *const u8, ...) -> i32;
        let function = LocalFunction::<6>::new(address_of(address as *const ()), Abi::Auto)
            .and_then(|function| function.with_variadic(2))
            .and_then(|function| function.with_float_arguments(&[(3, Float::F64), (5, Float::F64)]))
            .expect("prepare");
        let mut buffer = [0u8; 64];
        let format = b"%d|%.3f|%s|%.2f\0";
        let text = b"tail\0";
        // SAFETY: `sprintf` is variadic after two named parameters; the
        // format consumes exactly an int, a double, a string and a double,
        // and the buffer holds the output.
        let written = unsafe {
            function.call([
                buffer.as_mut_ptr() as usize as u64,
                format.as_ptr() as usize as u64,
                u64::from((-42i32) as u32),
                2.625f64.to_bits(),
                text.as_ptr() as usize as u64,
                1.25f64.to_bits(),
            ])
        }
        .expect("call");
        let written = usize::try_from(written as u32).expect("length");
        assert_eq!(&buffer[..written], b"-42|2.625|tail|1.25");
    }

    #[test]
    fn struct_declarations_and_calls_are_checked() {
        let address = Address::new(answer as extern "C" fn() -> u64 as usize as u64);
        let function = LocalFunction::<2>::new(address, Abi::Auto).expect("prepare");
        assert!(matches!(
            function.with_struct_arguments(&[(2, &pair_layout())]),
            Err(LocalError::InvalidArgument { index: 2, .. })
        ));
        let floats = function
            .with_float_arguments(&[(1, Float::F64)])
            .expect("floats");
        assert!(matches!(
            floats.with_struct_arguments(&[(1, &pair_layout())]),
            Err(LocalError::InvalidArgument { index: 1, .. })
        ));
        let structs = function
            .with_struct_arguments(&[(1, &pair_layout())])
            .expect("struct");
        // SAFETY: refused before anything is called: the struct slot is 0.
        assert!(matches!(
            unsafe { structs.call([0, 0]) },
            Err(LocalError::InvalidArgument { index: 1, .. })
        ));
        let returning = function.with_struct_return(&pair_layout()).expect("return");
        // SAFETY: refused before anything is called.
        assert!(matches!(
            unsafe { returning.call([0, 0]) },
            Err(LocalError::Unsupported { .. })
        ));
        // SAFETY: refused before anything is called: the buffer is short.
        assert!(matches!(
            unsafe { returning.call_struct([0, 0], &mut [0; 4]) },
            Err(LocalError::InvalidArgument { index: 2, .. })
        ));
        // SAFETY: refused before anything is called: no struct return.
        assert!(matches!(
            unsafe { function.call_struct([0, 0], &mut [0; 8]) },
            Err(LocalError::Unsupported { .. })
        ));
        // A floating-point return replaces the struct return.
        let float = returning.with_float_return(Float::F64);
        assert_ne!(float, returning);
    }

    #[test]
    fn variadic_declarations_are_checked() {
        let address = Address::new(answer as extern "C" fn() -> u64 as usize as u64);
        let function = LocalFunction::<3>::new(address, Abi::Auto).expect("prepare");
        assert!(matches!(
            function.with_variadic(4),
            Err(LocalError::InvalidArgument { index: 4, .. })
        ));
        let variadic = function.with_variadic(1).expect("variadic");
        assert!(matches!(
            variadic.with_float_arguments(&[(2, Float::F32)]),
            Err(LocalError::InvalidArgument { index: 2, .. })
        ));
        assert!(
            variadic
                .with_float_arguments(&[(0, Float::F32), (2, Float::F64)])
                .is_ok()
        );
    }

    #[cfg(target_arch = "x86")]
    #[test]
    fn x86_struct_conventions_the_compilers_disagree_on_are_refused() {
        let address = Address::new(answer as extern "C" fn() -> u64 as usize as u64);
        let fastcall = LocalFunction::<2>::new(address, Abi::Fastcall).expect("prepare");
        assert!(matches!(
            fastcall.with_struct_arguments(&[(1, &pair_layout())]),
            Err(LocalError::Unsupported { .. })
        ));
        assert!(matches!(
            fastcall.with_struct_return(&triple_layout()),
            Err(LocalError::Unsupported { .. })
        ));
        let single = StructLayout::new(4, 4, &[(0, Scalar::F32)]).expect("layout");
        let cdecl = LocalFunction::<0>::new(address, Abi::Cdecl).expect("prepare");
        assert!(matches!(
            cdecl.with_struct_return(&single),
            Err(LocalError::Unsupported { .. })
        ));
        let stdcall = LocalFunction::<1>::new(address, Abi::Stdcall).expect("prepare");
        assert!(matches!(
            stdcall.with_variadic(0),
            Err(LocalError::Unsupported { .. })
        ));
    }
}
