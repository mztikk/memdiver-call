//! In-process calls: call a function in the calling process.
//!
//! [`LocalFunction`] is the in-process counterpart of the remote caller. It
//! calls a function at a raw address in the current process, on the calling
//! thread, with the same argument model: up to six integer or pointer
//! arguments in `u64` slots and the raw integer return value.
//!
//! | Host | Conventions | Return value |
//! |------|-------------|--------------|
//! | Windows `x86` | `cdecl` (`Auto`), `stdcall`, `thiscall`, `fastcall`; 64-bit stack arguments | `EDX:EAX` |
//! | Windows `x86_64` | Microsoft x64 (`Auto`) | `RAX` |
//! | Linux `x86_64` | SysV AMD64 (`Auto`) | `RAX` |
//!
//! Preparing a function is safe and checks what can be checked once: the
//! argument count (at compile time), the address (not null, inside the
//! address space, in an executable region of this process), the convention
//! for this host, and the 64-bit argument declarations. The call itself is
//! `unsafe`: the library cannot know the function's real signature or what
//! it does.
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

use crate::{Abi, MAX_ARGUMENTS};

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
    wide: [bool; N],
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
            wide: [false; N],
        })
    }

    /// Declares which arguments are 64-bit.
    ///
    /// This applies only to `x86`: each listed argument occupies two 32-bit
    /// stack slots, low-order first, as the Microsoft x86 ABI requires.
    /// Register arguments (the `thiscall` `this`, the two `fastcall`
    /// arguments) cannot be wide. The list replaces any earlier declaration;
    /// an empty list is valid on every host and leaves every argument 32-bit.
    ///
    /// # Errors
    ///
    /// Returns [`LocalError::InvalidArgument`] for an index that is not below
    /// `N` or that is repeated, and [`LocalError::Unsupported`] for a wide
    /// register argument or any declaration on `x86_64`.
    pub fn with_wide_arguments(self, indices: &[usize]) -> Result<Self, LocalError> {
        if indices.is_empty() {
            return Ok(Self {
                wide: [false; N],
                ..self
            });
        }
        #[cfg(not(target_arch = "x86"))]
        {
            Err(LocalError::Unsupported {
                reason: "64-bit argument declarations only apply to 32-bit x86",
            })
        }
        #[cfg(target_arch = "x86")]
        {
            let mut wide = [false; N];
            for &index in indices {
                let Some(slot) = wide.get_mut(index) else {
                    return Err(LocalError::InvalidArgument {
                        index,
                        reason: "the wide-argument index is out of range",
                    });
                };
                if *slot {
                    return Err(LocalError::InvalidArgument {
                        index,
                        reason: "the wide-argument index is repeated",
                    });
                }
                *slot = true;
            }
            // A layout of zeros refuses a wide register argument now rather
            // than at every call.
            x86_args::build_flags(X86Abi::from(self.abi), &[0; N], &wide).map_err(from_x86)?;
            Ok(Self { wide, ..self })
        }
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
    /// The result is `RAX` on `x86_64` and `EDX:EAX` on `x86`. Only the bits
    /// of the function's declared return type are defined: cast the result
    /// to that type, as with the remote caller.
    ///
    /// # Errors
    ///
    /// On `x86`, returns [`LocalError::InvalidArgument`] when an argument
    /// that is not declared wide does not fit in 32 bits. Nothing is called
    /// then. On `x86_64` the call does not fail.
    ///
    /// # Safety
    ///
    /// The library checked only that the address is code. The caller must
    /// guarantee all of the following:
    ///
    /// - The address is the entry of a function with the prepared
    ///   convention that takes exactly `N` integer or pointer arguments,
    ///   with the declared ones 64-bit, and that returns an integer, a
    ///   pointer or nothing. A floating-point or by-value struct return is
    ///   not supported; on `x86` a floating-point return would be left on the
    ///   x87 stack.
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
            let layout = x86_args::build_flags(X86Abi::from(self.abi), &arguments, &self.wide)
                .map_err(from_x86)?;
            // SAFETY: the caller guarantees this method's contract for the
            // prepared address and convention; `layout` places these
            // arguments for that convention.
            Ok(unsafe { thunk::invoke(self.address, &layout) })
        }
        #[cfg(target_arch = "x86_64")]
        {
            let mut slots = [0u64; MAX_ARGUMENTS];
            for (slot, value) in slots.iter_mut().zip(arguments) {
                *slot = value;
            }
            // SAFETY: the caller guarantees this method's contract for the
            // prepared address; the convention is the platform default, and
            // unused argument slots are zero.
            Ok(unsafe { thunk::invoke(self.address, &slots) })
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

/// Maps a 32-bit layout failure to the local error.
#[cfg(target_arch = "x86")]
fn from_x86(error: X86Error) -> LocalError {
    match error {
        X86Error::Index(index) => LocalError::InvalidArgument {
            index,
            reason: "the wide-argument index is out of range",
        },
        X86Error::Duplicate(index) => LocalError::InvalidArgument {
            index,
            reason: "the wide-argument index is repeated",
        },
        X86Error::NarrowValue(index) => LocalError::InvalidArgument {
            index,
            reason: "the value does not fit in a 32-bit argument slot",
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

    use crate::x86_args::{MAX_STACK_SLOTS, X86Layout};

    /// What the thunk reads, at fixed offsets.
    #[repr(C)]
    struct Frame {
        function: u32,
        ecx: u32,
        edx: u32,
        count: u32,
        padding: u32,
        stack: [u32; MAX_STACK_SLOTS],
    }

    // The assembly below addresses these fields by offset.
    const _: () = {
        assert!(offset_of!(Frame, function) == 0);
        assert!(offset_of!(Frame, ecx) == 4);
        assert!(offset_of!(Frame, edx) == 8);
        assert!(offset_of!(Frame, count) == 12);
        assert!(offset_of!(Frame, padding) == 16);
        assert!(offset_of!(Frame, stack) == 20);
    };

    /// Calls `function` with `layout` and returns `EDX:EAX`.
    ///
    /// # Safety
    ///
    /// The contract of [`super::LocalFunction::call`] holds for `function`
    /// and the arguments `layout` places.
    pub(super) unsafe fn invoke(function: usize, layout: &X86Layout) -> u64 {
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
        };
        for (slot, value) in frame.stack.iter_mut().zip(stack) {
            *slot = *value;
        }
        let low: u32;
        let high: u32;
        // SAFETY: the caller guarantees the function contract. The thunk
        // saves ESP in EDI, which every x86 convention preserves across the
        // call, and restores it afterwards, so caller- and callee-cleanup
        // conventions leave ESP as it was. The pushes stay below the stack
        // pointer the block was entered with; `frame` lives above it. EAX
        // holds the frame pointer until the call reads the target from it.
        unsafe {
            asm!(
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
                inout("eax") &raw const frame => low,
                lateout("edx") high,
                out("edi") _,
                clobber_abi("C"),
            );
        }
        (u64::from(high) << 32) | u64::from(low)
    }
}

/// The 64-bit thunk: the platform convention with six register or stack
/// arguments.
#[cfg(target_arch = "x86_64")]
mod thunk {
    use core::arch::asm;
    use core::mem::offset_of;

    use crate::MAX_ARGUMENTS;

    /// What the thunk reads, at fixed offsets.
    #[repr(C)]
    struct Frame {
        function: u64,
        arguments: [u64; MAX_ARGUMENTS],
    }

    // The assembly below addresses these fields by offset.
    const _: () = {
        assert!(offset_of!(Frame, function) == 0);
        assert!(offset_of!(Frame, arguments) == 8);
        assert!(MAX_ARGUMENTS == 6);
    };

    /// Calls `function` with six argument slots and returns `RAX`.
    ///
    /// # Safety
    ///
    /// The contract of [`super::LocalFunction::call`] holds for `function`
    /// and `arguments`.
    pub(super) unsafe fn invoke(function: usize, arguments: &[u64; MAX_ARGUMENTS]) -> u64 {
        let frame = Frame {
            function: function as u64,
            arguments: *arguments,
        };
        let result: u64;
        // SAFETY: the caller guarantees the function contract. The thunk
        // saves RSP in R12, which both conventions preserve across the call,
        // aligns RSP to 16 bytes for the call, and restores it afterwards.
        // Microsoft x64: four register arguments, 32 bytes of shadow space,
        // then arguments 5 and 6 on the stack; all of it below the stack
        // pointer the block was entered with. R11 holds the frame pointer
        // until the call reads the target from it.
        #[cfg(windows)]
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
                "call qword ptr [r11]",
                "mov rsp, r12",
                in("r11") &raw const frame,
                lateout("rax") result,
                out("r12") _,
                clobber_abi("C"),
            );
        }
        // SAFETY: as above. SysV AMD64: six register arguments and AL = 0
        // (no vector registers) for a variadic callee. The block is not
        // `nostack`, so the compiler keeps nothing in the red zone across it.
        #[cfg(not(windows))]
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
                "xor eax, eax",
                "call qword ptr [r11]",
                "mov rsp, r12",
                in("r11") &raw const frame,
                lateout("rax") result,
                out("r12") _,
                clobber_abi("C"),
            );
        }
        result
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
