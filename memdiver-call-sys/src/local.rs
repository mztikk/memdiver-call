//! In-process calls: call a function in the calling process.
//!
//! [`LocalFunction`] is the in-process counterpart of the remote caller. It
//! calls a function at a raw address in the current process, on the calling
//! thread, with the same argument model: up to six arguments in `u64` slots
//! and the raw return value. Arguments are integers or pointers unless
//! declared floating-point, and the return value is an integer unless a
//! floating-point return is declared.
//!
//! | Host | Conventions | Integer return | Floating-point arguments and return |
//! |------|-------------|----------------|-------------------------------------|
//! | Windows `x86` | `cdecl` (`Auto`), `stdcall`, `thiscall`, `fastcall`; 64-bit stack arguments | `EDX:EAX` | stack slots; `ST0` |
//! | Windows `x86_64` | Microsoft x64 (`Auto`) | `RAX` | `XMM0`-`XMM3` by position, then stack slots; `XMM0` |
//! | Linux `x86_64` | SysV AMD64 (`Auto`) | `RAX` | `XMM0`-`XMM5` in order; `XMM0` |
//!
//! Preparing a function is safe and checks what can be checked once: the
//! argument count (at compile time), the address (not null, inside the
//! address space, in an executable region of this process), the convention
//! for this host, and the 64-bit and floating-point declarations. The call
//! itself is `unsafe`: the library cannot know the function's real signature
//! or what it does.
//!
//! Each host has one assembly thunk. It saves the stack pointer in a
//! callee-saved register, aligns the stack to 16 bytes, places the arguments
//! in the convention's registers and stack slots, calls, and restores the
//! stack pointer from the saved register. Caller- and callee-cleanup
//! conventions therefore leave the caller's stack exactly as it was. The
//! arguments are laid out in a fixed-size frame, so a call does not
//! allocate, which matters when it is made from inside a hook.

use std::error::Error as StdError;
use std::fmt;

use memdiver::{Address, Process, ProcessAccess};

use crate::types::{Classes, InvalidDeclaration};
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
/// and keep it. Calling it is [`LocalFunction::call`].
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
    /// declaration and keeps the floating-point ones; an empty list is valid
    /// on every host and leaves every argument 32-bit.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::InvalidArgument`] for an index that is not below
    /// `N`, that is repeated, or that is declared floating-point, and
    /// [`LocalError::Unsupported`] for a wide register argument or any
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
    /// and keeps the 64-bit ones.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::InvalidArgument`] for an index that is not below
    /// `N`, that is repeated, or that is declared 64-bit, and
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
    /// (`f64::from_bits(result)`).
    #[must_use]
    pub fn with_float_return(self, float: Float) -> Self {
        Self {
            classes: self.classes.with_result(Some(float)),
            ..self
        }
    }

    /// Returns the function with `classes`, once the convention can place
    /// them.
    fn declared(self, classes: Classes) -> Result<Self, LocalError> {
        // A layout of zeros refuses a wide or floating-point register
        // argument now rather than at every call.
        #[cfg(target_arch = "x86")]
        x86_args::build_classes(X86Abi::from(self.abi), &[0; N], &classes).map_err(from_x86)?;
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
    /// not fit in 32 bits, and on `x86` when an integer argument that is not
    /// declared wide does not. Nothing is called then.
    ///
    /// # Safety
    ///
    /// The library checked only that the address is code. The caller must
    /// guarantee all of the following:
    ///
    /// - The address is the entry of a function with the prepared
    ///   convention that takes exactly `N` arguments, integers or pointers
    ///   except the ones declared 64-bit or floating-point, and that returns
    ///   what was declared: an integer, a pointer or nothing, or the declared
    ///   floating-point type. It is not variadic, and it neither takes nor
    ///   returns a struct by value. A wrong return declaration on `x86`
    ///   unbalances the `x87` register stack.
    /// - Every argument is valid for that function: each pointer refers to
    ///   memory the function may access as it does, for as long as it does.
    /// - The function's own requirements hold on this thread: the thread it
    ///   must run on, the locks it takes or expects held, and re-entrancy.
    /// - The function returns normally. It must not unwind through this call
    ///   (C++ exception, Windows structured-exception unwind, `longjmp`) and
    ///   must not end the thread.
    /// - Its stack use fits in the calling thread's stack.
    pub unsafe fn call(&self, arguments: [u64; N]) -> Result<u64, LocalError> {
        #[cfg(target_arch = "x86")]
        {
            let layout = x86_args::build_classes(X86Abi::from(self.abi), &arguments, &self.classes)
                .map_err(from_x86)?;
            // SAFETY: the caller guarantees this method's contract for the
            // prepared address and convention; `layout` places these
            // arguments for that convention, and the return kind is the
            // declared one.
            Ok(unsafe { thunk::invoke(self.address, &layout, self.classes.result()) })
        }
        #[cfg(target_arch = "x86_64")]
        {
            self.classes
                .check_f32(&arguments)
                .map_err(from_declaration)?;
            let vector_result = self.classes.result().is_some();
            #[cfg(windows)]
            let raw = {
                let mut slots = [0u64; MAX_ARGUMENTS];
                for (slot, value) in slots.iter_mut().zip(arguments) {
                    *slot = value;
                }
                // SAFETY: the caller guarantees this method's contract for
                // the prepared address; the convention is the platform
                // default, and unused argument slots are zero.
                unsafe { thunk::invoke(self.address, &slots, vector_result) }
            };
            #[cfg(not(windows))]
            let raw = {
                let split = self.classes.sysv(&arguments);
                // SAFETY: as above; `split` assigns the arguments to the
                // SysV registers by their declared classes.
                unsafe { thunk::invoke(self.address, &split, vector_result) }
            };
            Ok(self.classes.mask_result(raw))
        }
    }
}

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
        X86Error::FloatRegister => LocalError::Unsupported {
            reason: "the thiscall `this` argument must be an integer or a pointer",
        },
        X86Error::Count(index) => LocalError::InvalidArgument {
            index,
            reason: "at most six arguments are supported",
        },
        X86Error::WideRegister => LocalError::Unsupported {
            reason: "64-bit register arguments are not supported; only stack arguments may be wide",
        },
    }
}

/// The 32-bit thunk: every x86 convention through one stack-restoring call.
#[cfg(target_arch = "x86")]
mod thunk {
    use core::arch::asm;
    use core::mem::offset_of;

    use crate::Float;
    use crate::x86_args::{MAX_STACK_SLOTS, X86Layout};

    /// `Frame::kind` for an integer return.
    const INTEGER: u32 = 0;
    /// `Frame::kind` for a `float` return.
    const F32: u32 = 1;
    /// `Frame::kind` for a `double` return.
    const F64: u32 = 2;

    /// What the thunk reads, and the floating-point result it writes, at
    /// fixed offsets.
    #[repr(C)]
    struct Frame {
        function: u32,
        ecx: u32,
        edx: u32,
        count: u32,
        padding: u32,
        stack: [u32; MAX_STACK_SLOTS],
        kind: u32,
        float: [u32; 2],
    }

    // The assembly below addresses these fields by offset.
    const _: () = {
        assert!(offset_of!(Frame, function) == 0);
        assert!(offset_of!(Frame, ecx) == 4);
        assert!(offset_of!(Frame, edx) == 8);
        assert!(offset_of!(Frame, count) == 12);
        assert!(offset_of!(Frame, padding) == 16);
        assert!(offset_of!(Frame, stack) == 20);
        assert!(MAX_STACK_SLOTS == 12);
        assert!(offset_of!(Frame, kind) == 68);
        assert!(offset_of!(Frame, float) == 72);
        assert!(INTEGER == 0 && F32 == 1 && F64 == 2);
    };

    /// Calls `function` with `layout` and returns `EDX:EAX`, or the bits of
    /// the `result` popped from `ST0`.
    ///
    /// # Safety
    ///
    /// The contract of [`super::LocalFunction::call`] holds for `function`,
    /// the arguments `layout` places, and the return type `result`.
    pub(super) unsafe fn invoke(function: usize, layout: &X86Layout, result: Option<Float>) -> u64 {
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
            stack: [0; MAX_STACK_SLOTS],
            kind: match result {
                None => INTEGER,
                Some(Float::F32) => F32,
                Some(Float::F64) => F64,
            },
            float: [0; 2],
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
        // `frame` lives above it. EAX holds the frame pointer until the call
        // reads the target from it. A floating-point result is popped from
        // ST0 into `frame.float`, which leaves the x87 stack empty again;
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
                "push dword ptr [eax + ecx*4 + 16]",
                "dec ecx",
                "jnz 2b",
                "3:",
                "mov ecx, dword ptr [eax + 4]",
                "mov edx, dword ptr [eax + 8]",
                "call dword ptr [eax]",
                "mov esp, edi",
                "mov ecx, dword ptr [ebx + 68]",
                "cmp ecx, 1",
                "je 4f",
                "cmp ecx, 2",
                "jne 5f",
                "fstp qword ptr [ebx + 72]",
                "jmp 5f",
                "4:",
                "fstp dword ptr [ebx + 72]",
                "5:",
                inout("eax") &raw mut frame => low,
                lateout("edx") high,
                out("ebx") _,
                out("edi") _,
                clobber_abi("C"),
            );
        }
        match result {
            None => (u64::from(high) << 32) | u64::from(low),
            Some(Float::F32) => u64::from(frame.float[0]),
            Some(Float::F64) => (u64::from(frame.float[1]) << 32) | u64::from(frame.float[0]),
        }
    }
}

/// The 64-bit thunks: the platform convention with six register or stack
/// arguments.
#[cfg(target_arch = "x86_64")]
mod thunk {
    use core::arch::asm;
    use core::mem::offset_of;

    use crate::MAX_ARGUMENTS;
    #[cfg(not(windows))]
    use crate::types::SysV;

    /// What the Microsoft x64 thunk reads, at fixed offsets.
    #[cfg(windows)]
    #[repr(C)]
    struct Frame {
        function: u64,
        arguments: [u64; MAX_ARGUMENTS],
    }

    // The assembly below addresses these fields by offset.
    #[cfg(windows)]
    const _: () = {
        assert!(offset_of!(Frame, function) == 0);
        assert!(offset_of!(Frame, arguments) == 8);
        assert!(MAX_ARGUMENTS == 6);
    };

    /// Calls `function` with six argument slots and returns `RAX`, or the
    /// low 64 bits of `XMM0` when `vector_result` is set.
    ///
    /// # Safety
    ///
    /// The contract of [`super::LocalFunction::call`] holds for `function`
    /// and `arguments`.
    #[cfg(windows)]
    pub(super) unsafe fn invoke(
        function: usize,
        arguments: &[u64; MAX_ARGUMENTS],
        vector_result: bool,
    ) -> u64 {
        let frame = Frame {
            function: function as u64,
            arguments: *arguments,
        };
        let integer: u64;
        let vector: u64;
        // SAFETY: the caller guarantees the function contract. The thunk
        // saves RSP in R12, which the convention preserves across the call,
        // aligns RSP to 16 bytes for the call, and restores it afterwards.
        // Four register arguments, each in both its general and its vector
        // register so that an integer and a floating-point parameter both
        // find it, 32 bytes of shadow space, then arguments 5 and 6 on the
        // stack; all of it below the stack pointer the block was entered
        // with. R11 holds the frame pointer until the call reads the target
        // from it.
        unsafe {
            asm!(
                "mov r12, rsp",
                "and rsp, -16",
                "sub rsp, 48",
                "mov rax, qword ptr [r11 + 40]",
                "mov qword ptr [rsp + 32], rax",
                "mov rax, qword ptr [r11 + 48]",
                "mov qword ptr [rsp + 40], rax",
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
                in("r11") &raw const frame,
                lateout("rax") integer,
                lateout("xmm0") vector,
                out("r12") _,
                clobber_abi("C"),
            );
        }
        if vector_result { vector } else { integer }
    }

    /// What the SysV AMD64 thunk reads, at fixed offsets.
    #[cfg(not(windows))]
    #[repr(C)]
    struct Frame {
        function: u64,
        integers: [u64; MAX_ARGUMENTS],
        vectors: [u64; MAX_ARGUMENTS],
        count: u64,
    }

    // The assembly below addresses these fields by offset.
    #[cfg(not(windows))]
    const _: () = {
        assert!(offset_of!(Frame, function) == 0);
        assert!(offset_of!(Frame, integers) == 8);
        assert!(offset_of!(Frame, vectors) == 56);
        assert!(offset_of!(Frame, count) == 104);
        assert!(MAX_ARGUMENTS == 6);
    };

    /// Calls `function` with the SysV register assignment `split` and
    /// returns `RAX`, or the low 64 bits of `XMM0` when `vector_result` is
    /// set.
    ///
    /// # Safety
    ///
    /// The contract of [`super::LocalFunction::call`] holds for `function`
    /// and the arguments `split` assigns.
    #[cfg(not(windows))]
    pub(super) unsafe fn invoke(function: usize, split: &SysV, vector_result: bool) -> u64 {
        let frame = Frame {
            function: function as u64,
            integers: split.integers,
            vectors: split.xmm,
            count: split.vectors as u64,
        };
        let integer: u64;
        let vector: u64;
        // SAFETY: the caller guarantees the function contract. The thunk
        // saves RSP in R12, which the convention preserves across the call,
        // aligns RSP to 16 bytes for the call, and restores it afterwards.
        // Six integer and six vector registers, and AL holding the number of
        // vector registers used, as a variadic callee needs. The block is
        // not `nostack`, so the compiler keeps nothing in the red zone
        // across it. R11 holds the frame pointer until the call reads the
        // target from it.
        unsafe {
            asm!(
                "mov r12, rsp",
                "and rsp, -16",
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
                "mov rax, qword ptr [r11 + 104]",
                "call qword ptr [r11]",
                "mov rsp, r12",
                in("r11") &raw const frame,
                lateout("rax") integer,
                lateout("xmm0") vector,
                out("r12") _,
                clobber_abi("C"),
            );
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
}
