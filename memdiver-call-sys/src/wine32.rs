//! Native Linux `x86_64` caller into a 32-bit Windows PE hosted by Wine.
//!
//! This is the 0.5.0 interface, kept so `memdiver-call` 0.5.0 builds against
//! this release unchanged. It makes the same calls as [`crate::wine`],
//! restricted to 32-bit targets. New code uses [`crate::wine`], which serves
//! 32- and 64-bit targets; see it for the mechanism and safe points.

use std::time::Duration;

use memdiver::Process;

use crate::error::{CallOutcome, SysError};
use crate::wine::{self, WineBitness};
use crate::{Abi, Signature};

/// A detected 32-bit Windows PE loaded into a Wine process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WineTarget {
    module_base: u64,
}

impl WineTarget {
    /// Returns the load address of the PE main module.
    #[must_use]
    pub const fn module_base(self) -> u64 {
        self.module_base
    }
}

/// One call request on a 32-bit Windows PE under Wine.
#[derive(Clone, Copy, Debug)]
pub struct CallSpec<'a> {
    /// Function address in the 32-bit Windows address space.
    pub function: u64,
    /// Argument values, one per declared argument.
    pub args: &'a [u64],
    /// Calling convention.
    pub abi: Abi,
    /// Indices in `args` that are 64-bit and occupy two stack slots.
    pub wide_arguments: &'a [usize],
    /// Optional safe-point instruction address in 32-bit code.
    pub safe_point: Option<u64>,
    /// Bound on the safe-point wait, not on the call itself.
    pub timeout: Duration,
}

/// Waits for and attaches to a Wine process.
///
/// The returned value is a guard: dropping it without calling
/// [`Attached::call`] or [`Attached::detach`] detaches without reporting
/// errors.
#[derive(Debug)]
pub struct Attached(wine::Attached);

impl Attached {
    /// Runs one call with the chosen 32-bit Windows ABI.
    ///
    /// `safe_point` is an instruction address in 32-bit PE code. When it is
    /// `Some`, the thread is resumed until the hardware breakpoint at that
    /// address fires, then the call is made and the same breakpoint catches
    /// the return. When it is `None`, the call is only made if the initial
    /// stop is already in 32-bit mode.
    ///
    /// The request's `timeout` bounds the safe-point wait, not the call
    /// itself.
    pub fn call(self, process: &Process, spec: &CallSpec<'_>) -> CallOutcome {
        let spec = wine::CallSpec {
            function: spec.function,
            args: spec.args,
            abi: spec.abi,
            signature: Signature {
                wide_arguments: spec.wide_arguments,
                ..Signature::default()
            },
            safe_point: spec.safe_point,
            timeout: spec.timeout,
        };
        self.0.call(process, WineBitness::Bits32, &spec)
    }

    /// Detaches without running a call.
    ///
    /// # Errors
    ///
    /// Returns the operating-system failure when `PTRACE_DETACH` fails. A
    /// target that already exited is treated as detached, but a target that is
    /// merely running is reported instead.
    pub fn detach(self) -> Result<(), SysError> {
        self.0.detach()
    }
}

/// Attaches to the Wine PE process `pid` and stops its main thread.
///
/// # Errors
///
/// Returns [`SysError::Unsupported`] when `tid` is not the main thread or the
/// target has CET shadow stack enabled, [`SysError::TargetExited`] when the
/// target is gone, and [`SysError::Platform`] when `ptrace` fails (for example
/// because Yama denies access or another tracer exists).
pub fn attach(pid: u32, tid: u32) -> Result<Attached, SysError> {
    wine::attach(pid, tid).map(Attached)
}

/// Detects the 32-bit Windows PE main module of a Wine process.
///
/// Scans the target's file-backed regions for a `.exe` file and parses the PE
/// header at the mapping base.
///
/// # Errors
///
/// Returns [`SysError::Unsupported`] when no 32-bit PE main module is found
/// (including a 64-bit PE), and [`SysError::Inspect`] when region enumeration
/// fails.
pub fn detect(process: &Process) -> Result<WineTarget, SysError> {
    let executables = wine::executables(process)?;
    if let Some(found) = executables
        .iter()
        .find(|candidate| candidate.bitness() == WineBitness::Bits32)
    {
        return Ok(WineTarget {
            module_base: found.module_base(),
        });
    }
    let reason = if executables
        .iter()
        .any(|candidate| candidate.bitness() == WineBitness::Bits64)
    {
        "the target's main module is a 64-bit PE; only 32-bit Wine targets are supported"
    } else {
        "no 32-bit Windows PE main module was found; is the target a Wine PE process?"
    };
    Err(SysError::Unsupported {
        operation: "RemoteCaller::open_wine",
        reason,
    })
}
