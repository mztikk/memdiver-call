//! Linux `ptrace` backend.
//!
//! The mechanism redirects the interrupted thread's `RIP` to the target
//! function, uses a hardware execution breakpoint at the interrupted
//! instruction as a return breakpoint, saves and restores the full thread
//! state, and detaches. It never writes to target code.
//!
//! # Safety model
//!
//! Only the selected thread is stopped. The target's other threads keep
//! running. The called function therefore runs in the context of a thread
//! that may hold locks or own thread-local state; the library cannot make that
//! transparent. The caller owns the consequences.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::io;
use std::mem::MaybeUninit;
use std::sync::OnceLock;

use memdiver::{Address, Process, RegionMap};

use crate::error::{CallOutcome, CallStatus, OsFailure, SysError};
use crate::frame::{self, STACK_HEADROOM};
use crate::structs::{round_up, store_sysv};
use crate::types::{Classes, Prototype, Signature, struct_bytes};
use crate::x87::Extended;
use crate::{Failures, MAX_ARGUMENTS, debug, inspect};

/// `PTRACE_GETREGSET`/`PTRACE_SETREGSET` identifier for the extended xstate.
const NT_X86_XSTATE: u32 = 0x202;

/// `PTRACE_GETREGSET`/`PTRACE_SETREGSET` identifier for the legacy FP state.
///
/// This is `NT_FPREGSET`/`NT_PRFPREG` (both are 2) on x86.
const NT_PRFPREG: u32 = 2;

/// `siginfo_t::si_code` for a hardware-breakpoint trap.
///
/// This is `TRAP_HWBKPT` from `asm/trap_pf.h`; `libc` does not export it.
const TRAP_HWBKPT: i32 = 4;

/// `status >> 16` value for a `PTRACE_EVENT_STOP` stop.
///
/// `libc` exposes this for some targets but not for `linux-gnu`.
const PTRACE_EVENT_STOP: libc::c_int = 128;

/// Direction flag: the ABI requires `DF = 0` at function entry.
const EFLAGS_DF: u64 = 1 << 10;

/// Trap flag: a called function must not single-step the target.
const EFLAGS_TF: u64 = 1 << 8;

/// Resume flag: suppresses the instruction breakpoint for one instruction.
///
/// When the interrupted instruction lies inside the called function, the
/// return breakpoint also fires while the callee executes that instruction.
/// Setting `RF` lets that instruction run once so the breakpoint can fire
/// again at the real return.
const EFLAGS_RF: u64 = 1 << 16;

/// Upper bound on early return-breakpoint hits before the call is failed.
const MAX_EARLY_BREAKPOINT_STOPS: usize = 4096;

/// Upper bound on forwarded signal stops before a call is declared failed.
///
/// This only exists so a pathological signal storm cannot hang the caller
/// forever.
const MAX_SIGNAL_STOPS: usize = 1024;

/// Upper bound on identical fault-signal stops before the call is declared
/// wedged on an undispatched exception.
///
/// A fault that the target resolves advances the instruction pointer within a
/// delivery or two; this many identical faults at the same instruction mean
/// forwarding cannot clear it, so the call is failed with
/// [`CallStatus::UndispatchedException`] rather than grinding to
/// [`MAX_SIGNAL_STOPS`] and returning a bare signal.
const MAX_FAULT_REPEATS: usize = 16;

/// Upper bound for the user xstate area this backend is willing to allocate.
///
/// The architectural xstate area is currently below 11 KiB (AMX); 64 KiB leaves
/// room for future components while still refusing an unexpected size instead
/// of silently truncating it.
const XSTATE_MAX_SIZE: usize = 64 * 1024;

/// Alignment required by the `XSAVE` area.
const XSTATE_ALIGN: usize = 64;

/// Size of the legacy x87/SSE register set (`NT_PRFPREG`).
const FPREGSET_SIZE: usize = std::mem::size_of::<libc::user_fpregs_struct>();

/// Offset of the `x87` status word in the `FXSAVE` area that starts both
/// floating-point register sets.
const FXSAVE_FSW: usize = 2;

/// Offset of the abridged `x87` tag word: bit `i` set means physical register
/// `i` holds a value.
const FXSAVE_FTW: usize = 4;

/// Offset of `ST0`, in stack order, 16 bytes per register.
const FXSAVE_ST0: usize = 32;

/// Offset of `XMM0`, 16 bytes per register.
const FXSAVE_XMM: usize = 160;

/// Offset of `XSTATE_BV` in the `XSAVE` header that follows the `FXSAVE`
/// area.
const XSAVE_XSTATE_BV: usize = 512;

/// `XSTATE_BV` bit of the SSE component (`XMM0`-`XMM15` and `MXCSR`). With
/// the bit clear the kernel loads the component's initial state and ignores
/// the bytes in the buffer.
const XSTATE_SSE: u64 = 1 << 1;

/// Byte offset of `u_debugreg[0]` in `struct user`.
const DEBUG_REGISTER_BASE: usize = std::mem::offset_of!(libc::user, u_debugreg);

/// `DR6` holds the breakpoint status bits.
pub(crate) const DR6_OFFSET: usize = DEBUG_REGISTER_BASE + 6 * 8;

/// `DR7` holds the breakpoint control bits.
pub(crate) const DR7_OFFSET: usize = DEBUG_REGISTER_BASE + 7 * 8;

/// A thread stopped by [`attach`], with best-effort detach on drop.
///
/// The value is a guard: dropping it without calling [`Attached::call`] or
/// [`Attached::detach`] detaches without reporting errors. The explicit
/// methods report them.
#[derive(Debug)]
pub struct Attached {
    tid: libc::pid_t,
    armed: bool,
    /// The debug-register state to restore if the call unwinds.
    debug: Option<DebugState>,
}

impl Attached {
    /// Runs the call on the stopped thread, restores the saved state, and
    /// detaches.
    ///
    /// The result and any cleanup failure are returned separately; see
    /// [`CallOutcome`].
    ///
    /// This is [`Attached::call_typed`] with every argument an integer.
    pub fn call(self, process: &Process, function: u64, args: &[u64]) -> CallOutcome {
        self.call_typed(process, function, args, &Signature::default())
    }

    /// Runs the call with declared argument and return types, restores the
    /// saved state, and detaches.
    ///
    /// The SysV AMD64 convention passes integer arguments in `RDI`, `RSI`,
    /// `RDX`, `RCX`, `R8`, `R9` and floating-point arguments in `XMM0` and
    /// on, each kind in its own order; `AL` holds the number of vector
    /// registers used, as a variadic callee needs. A floating-point return is
    /// read from `XMM0`, a `float` in the low 32 bits. Up to six arguments
    /// are accepted when any is floating-point; 64-bit declarations are
    /// refused because every argument is already 64-bit.
    ///
    /// This is [`Attached::call_prototype`] without structs.
    pub fn call_typed(
        self,
        process: &Process,
        function: u64,
        args: &[u64],
        signature: &Signature<'_>,
    ) -> CallOutcome {
        self.call_prototype(
            process,
            function,
            args,
            signature,
            &Prototype::new(),
            &mut [],
        )
    }

    /// Runs the call with declared argument and return types, structs and a
    /// variadic parameter list, restores the saved state, and detaches.
    ///
    /// Like [`Attached::call_typed`], and:
    ///
    /// - A struct argument's slot holds 0 and its bytes come from
    ///   `prototype`. A struct of at most 16 bytes with naturally aligned
    ///   fields takes one register per eightbyte (an integer register, or a
    ///   vector register for an eightbyte of only floating-point fields) when
    ///   all of them are free; any other struct is copied onto the stack.
    ///   Arguments that find no register follow on the stack in order.
    /// - A struct return is written into `result`, which must be exactly its
    ///   size; without one `result` must be empty. A struct the convention
    ///   returns in registers is assembled from `RAX`/`RDX` and
    ///   `XMM0`/`XMM1`; a larger one is returned through a buffer in the call
    ///   frame whose address goes in `RDI`. The outcome's value is then 0.
    /// - A variadic declaration only checks the arguments: `AL` always
    ///   holds the number of vector registers used.
    ///
    /// Up to six arguments are accepted when any is a struct or a struct is
    /// returned.
    pub fn call_prototype(
        mut self,
        process: &Process,
        function: u64,
        args: &[u64],
        signature: &Signature<'_>,
        prototype: &Prototype<'_>,
        result: &mut [u8],
    ) -> CallOutcome {
        let request = Request {
            function,
            args,
            signature,
            prototype,
        };
        let outcome = run(&mut self, process, &request, result);
        self.armed = false;
        outcome
    }

    /// Detaches without running a call.
    ///
    /// # Errors
    ///
    /// Returns the operating-system failure when `PTRACE_DETACH` fails. A
    /// target that already exited (`ESRCH`) is treated as detached, but a
    /// target that is merely running is reported instead.
    pub fn detach(mut self) -> Result<(), SysError> {
        self.armed = false;
        detach(self.tid)
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        if self.armed {
            // Panic safety: restore the debug registers if the call armed them
            // before unwinding, then detach.
            if let Some(debug) = &self.debug {
                let _ = restore_debug_state(self.tid, debug);
            }
            let _ = detach(self.tid);
        }
    }
}

/// Attaches to `tid` and stops it.
///
/// `pid` is used for the shadow-stack check and must be the thread-group
/// leader; v1 only supports the main thread, so `tid` must equal `pid`.
///
/// # Errors
///
/// Returns [`SysError::Unsupported`] when CET shadow stack is enabled for the
/// target, [`SysError::TargetExited`] when the target is gone, and
/// [`SysError::Platform`] when `ptrace` fails (for example because another
/// tracer exists or Yama denies access).
pub fn attach(pid: u32, tid: u32) -> Result<Attached, SysError> {
    let tid = attach_thread(pid, tid)?;
    Ok(Attached {
        tid,
        armed: true,
        debug: None,
    })
}

/// Attaches to and stops `tid`, returning the Linux thread id.
///
/// Shared by the native and the Wine 32-bit guards.
pub(crate) fn attach_thread(pid: u32, tid: u32) -> Result<libc::pid_t, SysError> {
    if tid != pid {
        return Err(SysError::Unsupported {
            operation: "attach",
            reason: "only the main thread (TID == PID) is supported",
        });
    }
    let tid = libc::pid_t::try_from(tid).map_err(|_| SysError::InvalidArgument {
        index: usize::MAX,
        reason: "thread id does not fit in a pid_t",
    })?;

    check_shadow_stack(pid)?;

    ptrace_raw(libc::PTRACE_SEIZE, tid, 0, 0, "PTRACE_SEIZE")?;
    if let Err(error) = ptrace_raw(libc::PTRACE_INTERRUPT, tid, 0, 0, "PTRACE_INTERRUPT") {
        let _ = detach(tid);
        return Err(error);
    }
    match wait_for_initial_stop(tid) {
        Ok(()) => Ok(tid),
        Err(error) => {
            let _ = detach(tid);
            Err(error)
        }
    }
}

/// Saved debug-register state.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DebugState {
    pub(crate) slots: [u64; 4],
    pub(crate) dr6: u64,
    pub(crate) dr7: u64,
}

/// How the floating-point/SIMD state is saved on this host.
#[derive(Clone, Copy, Debug)]
enum FpLayout {
    /// The extended `XSAVE` area, with this many bytes.
    Xstate(usize),
    /// The legacy x87/SSE register set.
    Legacy,
}

/// Cached host floating-point layout, probed on the first call.
static FP_LAYOUT: OnceLock<FpLayout> = OnceLock::new();

/// Saved floating-point/SIMD register set.
pub(crate) struct FpState {
    buffer: AlignedBuf,
    len: usize,
    regset: u32,
}

impl FpState {
    /// A zeroed legacy register set, for unit tests of the accessors.
    #[cfg(test)]
    pub(crate) fn zeroed_legacy() -> Self {
        Self {
            buffer: AlignedBuf::new(FPREGSET_SIZE).expect("buffer"),
            len: FPREGSET_SIZE,
            regset: NT_PRFPREG,
        }
    }

    /// Places `value` in `ST0` with `TOP` 7 and its tag set, as one push onto
    /// an empty stack leaves it, for unit tests.
    #[cfg(test)]
    pub(crate) fn push_st0_for_tests(&mut self, value: Extended) {
        let bytes = self.bytes_mut();
        bytes[FXSAVE_FSW..FXSAVE_FSW + 2].copy_from_slice(&(7u16 << 11).to_le_bytes());
        bytes[FXSAVE_FTW] = 1 << 7;
        bytes[FXSAVE_ST0..FXSAVE_ST0 + 10].copy_from_slice(&value);
    }

    /// The register set as bytes.
    fn bytes(&self) -> &[u8] {
        // SAFETY: `buffer` was allocated zeroed with exactly `len` bytes and
        // lives as long as `self`; the shared borrow of `self` excludes a
        // concurrent mutable view.
        unsafe { std::slice::from_raw_parts(self.buffer.as_ptr(), self.len) }
    }

    /// The register set as mutable bytes.
    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in `bytes`; the exclusive borrow of `self` makes this
        // the only view of the buffer.
        unsafe { std::slice::from_raw_parts_mut(self.buffer.as_mut_ptr(), self.len) }
    }

    /// Returns an independent copy, to modify for a call while the original
    /// stays saved for the restore.
    pub(crate) fn duplicate(&self) -> Result<Self, SysError> {
        let mut copy = Self {
            buffer: AlignedBuf::new(self.len)?,
            len: self.len,
            regset: self.regset,
        };
        copy.bytes_mut().copy_from_slice(self.bytes());
        Ok(copy)
    }

    /// Returns the low 64 bits of `XMM<index>`.
    pub(crate) fn xmm_low(&self, index: usize) -> u64 {
        let start = FXSAVE_XMM + 16 * index;
        self.bytes()
            .get(start..start + 8)
            .and_then(|bytes| bytes.try_into().ok())
            .map_or(0, u64::from_le_bytes)
    }

    /// Sets `XMM<index>` to `value` with the upper 64 bits zero, and marks
    /// the SSE component in use so that the kernel loads it.
    pub(crate) fn set_xmm_low(&mut self, index: usize, value: u64) {
        let start = FXSAVE_XMM + 16 * index;
        if let Some(register) = self.bytes_mut().get_mut(start..start + 16) {
            let (low, high) = register.split_at_mut(8);
            low.copy_from_slice(&value.to_le_bytes());
            high.fill(0);
        }
        if self.regset == NT_X86_XSTATE
            && let Some(header) = self
                .bytes_mut()
                .get_mut(XSAVE_XSTATE_BV..XSAVE_XSTATE_BV + 8)
        {
            let mut bits = [0u8; 8];
            bits.copy_from_slice(header);
            let in_use = u64::from_le_bytes(bits) | XSTATE_SSE;
            header.copy_from_slice(&in_use.to_le_bytes());
        }
    }

    /// Marks every `x87` register empty, as the 32-bit Windows convention
    /// requires at a call, so that a value in `ST0` afterwards is the
    /// function's result.
    ///
    /// With the `x87` component in its initial state the stack is already
    /// empty and the kernel ignores the tag byte.
    pub(crate) fn empty_x87_stack(&mut self) {
        if let Some(tags) = self.bytes_mut().get_mut(FXSAVE_FTW) {
            *tags = 0;
        }
    }

    /// Returns `ST0` when the top of the `x87` stack holds a value.
    pub(crate) fn st0(&self) -> Option<Extended> {
        let bytes = self.bytes();
        let status = u16::from_le_bytes([*bytes.get(FXSAVE_FSW)?, *bytes.get(FXSAVE_FSW + 1)?]);
        let top = (status >> 11) & 0x7;
        let tags = *bytes.get(FXSAVE_FTW)?;
        if (tags >> top) & 1 == 0 {
            return None;
        }
        bytes.get(FXSAVE_ST0..FXSAVE_ST0 + 10)?.try_into().ok()
    }
}

/// A 64-byte-aligned, zeroed buffer for the `XSAVE` area.
struct AlignedBuf {
    pointer: std::ptr::NonNull<u8>,
    layout: Layout,
}

impl AlignedBuf {
    /// Allocates a zeroed, 64-byte-aligned buffer of `len` bytes.
    fn new(len: usize) -> Result<Self, SysError> {
        debug_assert!(len > 0, "the xstate buffer is never empty");
        let layout = Layout::from_size_align(len, XSTATE_ALIGN)
            .map_err(|_| allocation_error("the xstate buffer size is invalid"))?;
        // SAFETY: `layout` has a non-zero size because every caller passes a
        // positive length.
        let pointer = unsafe { alloc_zeroed(layout) };
        let Some(pointer) = std::ptr::NonNull::new(pointer) else {
            return Err(allocation_error("the xstate buffer allocation failed"));
        };
        Ok(Self { pointer, layout })
    }

    fn as_ptr(&self) -> *const u8 {
        self.pointer.as_ptr()
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.pointer.as_ptr()
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: `pointer` was allocated with `alloc_zeroed` and `layout`, and
        // this is its only deallocation.
        unsafe { dealloc(self.pointer.as_ptr(), self.layout) };
    }
}

/// Builds an allocation failure for the floating-point buffer.
fn allocation_error(reason: &'static str) -> SysError {
    SysError::Inspect {
        operation: "allocate the floating-point state buffer",
        source: Box::new(io::Error::other(reason)),
    }
}

/// Resolves the declared types of a native SysV AMD64 call and checks the
/// struct result buffer.
fn native_classes(
    args: &[u64],
    signature: &Signature<'_>,
    prototype: &Prototype<'_>,
    result_len: usize,
) -> Result<Classes, SysError> {
    if !signature.wide_arguments.is_empty() {
        return Err(SysError::Unsupported {
            operation: "remote call",
            reason: "64-bit argument declarations only apply to 32-bit targets",
        });
    }
    let classes = Classes::resolve_prototype(args.len(), signature, prototype)?;
    if args.len() > MAX_ARGUMENTS && (!signature.float_arguments.is_empty() || classes.has_struct())
    {
        // Floating-point and struct arguments change which registers are
        // used, so the seventh argument would not go on the stack where the
        // frame puts it.
        return Err(SysError::InvalidArgument {
            index: MAX_ARGUMENTS,
            reason: "at most six arguments are supported with floating-point or struct declarations",
        });
    }
    classes.check_f32(args)?;
    classes.check_struct_slots(args)?;
    classes.check_result_buffer(args.len(), result_len)?;
    Ok(classes)
}

/// Runs a call on a stopped thread and always attempts restore and detach.
fn run(
    attached: &mut Attached,
    process: &Process,
    request: &Request<'_>,
    result: &mut [u8],
) -> CallOutcome {
    let tid = attached.tid;
    let classes = match native_classes(
        request.args,
        request.signature,
        request.prototype,
        result.len(),
    ) {
        Ok(classes) => classes,
        Err(error) => {
            return CallOutcome {
                result: Err(error),
                cleanup: detach(tid).err(),
            };
        }
    };
    let saved_registers = match get_registers(tid) {
        Ok(registers) => registers,
        Err(error) => {
            return CallOutcome {
                result: Err(error),
                cleanup: detach(tid).err(),
            };
        }
    };
    let saved_fp = match get_fp_state(tid) {
        Ok(state) => state,
        Err(error) => {
            return CallOutcome {
                result: Err(error),
                cleanup: detach(tid).err(),
            };
        }
    };
    let saved_debug = match read_debug_state(tid) {
        Ok(state) => state,
        Err(error) => {
            return CallOutcome {
                result: Err(error),
                cleanup: detach(tid).err(),
            };
        }
    };
    attached.debug = Some(saved_debug);

    let call = Call {
        function: request.function,
        args: request.args,
        classes: &classes,
        prototype: request.prototype,
    };
    let saved = Saved {
        registers: &saved_registers,
        fp: &saved_fp,
        debug: &saved_debug,
    };
    let result = execute(tid, process, &call, &saved, result);
    let deliver = deliver_on_detach(&result);
    let cleanup = restore_and_detach(
        tid,
        &saved_registers,
        Some(&saved_fp),
        &saved_debug,
        deliver,
    )
    .err();
    CallOutcome { result, cleanup }
}

/// One native call request as the caller made it.
struct Request<'a> {
    function: u64,
    args: &'a [u64],
    signature: &'a Signature<'a>,
    prototype: &'a Prototype<'a>,
}

/// One native call request with its resolved types.
struct Call<'a> {
    function: u64,
    args: &'a [u64],
    classes: &'a Classes,
    prototype: &'a Prototype<'a>,
}

/// The thread state saved before the call.
struct Saved<'a> {
    registers: &'a libc::user_regs_struct,
    fp: &'a FpState,
    debug: &'a DebugState,
}

/// Performs the redirection, resume, breakpoint wait, and result read.
fn execute(
    tid: libc::pid_t,
    process: &Process,
    call: &Call<'_>,
    saved: &Saved<'_>,
    result: &mut [u8],
) -> Result<u64, SysError> {
    let Call {
        function,
        args,
        classes,
        prototype,
    } = *call;
    let saved_debug = saved.debug;
    let saved_fp = saved.fp;
    let saved = saved.registers;
    // One region snapshot serves every address check in this call.
    let regions = process
        .region_map()
        .map_err(inspect("Process::region_map"))?;
    ensure_executable(
        &regions,
        function,
        "the function address is not in an executable region",
    )?;
    ensure_executable(
        &regions,
        saved.rip,
        "the interrupted instruction pointer is not in an executable region",
    )?;

    // The stack part: the arguments that found no register, then the
    // seventh and later integer arguments, then the buffer of a struct
    // returned in memory, each part starting on a 16-byte boundary.
    let structs = struct_bytes(prototype.struct_arguments());
    let mut split = classes.sysv(args, &structs);
    let mut stack: Vec<u64> = split.stack().to_vec();
    stack.extend_from_slice(args.get(MAX_ARGUMENTS..).unwrap_or(&[]));
    let stack_bytes = round_up(stack.len() * 8, 16);
    let memory_return = classes.struct_result().filter(|shape| shape.sysv.is_none());
    let buffer_bytes = memory_return.map_or(0, |shape| round_up(shape.size, 16));
    let above =
        u64::try_from(stack_bytes + buffer_bytes).map_err(|_| SysError::InvalidArgument {
            index: MAX_ARGUMENTS,
            reason: "the call frame is too large",
        })?;
    let layout = frame::layout_above(saved.rsp, above).ok_or(SysError::InvalidAddress {
        address: saved.rsp,
        reason: "the stack pointer is too low for a call frame",
    })?;
    ensure_frame(&regions, layout.frame, layout.end, saved.rsp)?;
    let buffer = layout.frame + 8 + stack_bytes as u64;
    split.set_hidden(buffer);

    let slot = debug::free_slot(saved_debug.dr7).ok_or(SysError::Unsupported {
        operation: "remote call",
        reason: "the target uses all four hardware debug registers",
    })?;

    // Return address, the stack arguments and a zeroed return buffer,
    // written in one transfer so the frame is never observed half-built by
    // another thread that shares the stack.
    let mut frame_bytes =
        Vec::with_capacity(usize::try_from(layout.end - layout.frame).unwrap_or(8));
    frame_bytes.extend_from_slice(&saved.rip.to_le_bytes());
    for word in &stack {
        frame_bytes.extend_from_slice(&word.to_le_bytes());
    }
    frame_bytes.resize(8 + stack_bytes + buffer_bytes, 0);
    process
        .write(Address::new(layout.frame), &frame_bytes)
        .map_err(inspect("Process::write"))?;

    // Arm the breakpoint before redirecting execution. Arm after the frame
    // write so a failing write never leaves a breakpoint behind.
    poke_user(
        tid,
        debug_register_offset(slot),
        saved.rip,
        "PTRACE_POKEUSER(DR0-DR3)",
    )?;
    poke_user(
        tid,
        DR7_OFFSET,
        debug::enable_execute(saved_debug.dr7, slot),
        "PTRACE_POKEUSER(DR7)",
    )?;

    let mut registers = *saved;
    registers.rip = function;
    registers.rsp = layout.frame;
    // Cancel a pending syscall restart; otherwise a thread stopped inside a
    // blocking syscall resumes the wrong instruction.
    registers.orig_rax = u64::MAX;
    // The ABI requires the direction flag to be clear at function entry, and
    // the trap flag must not single-step the callee.
    registers.eflags &= !(EFLAGS_DF | EFLAGS_TF);
    let [rdi, rsi, rdx, rcx, r8, r9] = split.integers;
    registers.rdi = rdi;
    registers.rsi = rsi;
    registers.rdx = rdx;
    registers.rcx = rcx;
    registers.r8 = r8;
    registers.r9 = r9;
    // AL bounds the vector registers a variadic callee saves.
    registers.rax = split.vectors as u64;
    if split.vectors > 0 {
        // The run restores `saved_fp` afterwards, on every path.
        let mut fp = saved_fp.duplicate()?;
        for (index, value) in split.xmm.iter().take(split.vectors).enumerate() {
            fp.set_xmm_low(index, *value);
        }
        set_fp_state(tid, &fp)?;
    }
    set_registers(tid, &registers)?;

    resume(tid, 0)?;
    // A real return has popped the synthetic return address, so RSP is above
    // the frame; that is how it is told apart from the callee executing the
    // interrupted instruction itself.
    wait_for_breakpoint(tid, saved.rip, slot, layout.frame)?;
    if let Some(shape) = classes.struct_result() {
        match shape.sysv {
            Some(eightbytes) => {
                let returned = get_registers(tid)?;
                let fp = get_fp_state(tid)?;
                store_sysv(
                    result,
                    eightbytes,
                    [returned.rax, returned.rdx],
                    [fp.xmm_low(0), fp.xmm_low(1)],
                );
            }
            None => {
                process
                    .read(Address::new(buffer), result)
                    .map_err(inspect("Process::read"))?;
            }
        }
        return Ok(0);
    }
    match classes.result() {
        None => Ok(get_registers(tid)?.rax),
        Some(_) => Ok(classes.mask_result(get_fp_state(tid)?.xmm_low(0))),
    }
}

/// Waits for the initial `PTRACE_INTERRUPT` stop.
pub(crate) fn wait_for_initial_stop(tid: libc::pid_t) -> Result<(), SysError> {
    let mut forwarded = 0usize;
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` is a valid, writable `c_int`; `tid` is the traced
        // thread owned by this process.
        let result = unsafe { libc::waitpid(tid, &mut status, libc::__WALL) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(platform("waitpid", &error));
        }
        if libc::WIFSTOPPED(status) {
            if is_event_stop(status) {
                // `PTRACE_INTERRUPT` reports an event stop with `SIGTRAP`. Any
                // other event stop is a job-control group-stop, which must not
                // be treated as the attach stop.
                if libc::WSTOPSIG(status) == libc::SIGTRAP {
                    return Ok(());
                }
                return Err(SysError::Unsupported {
                    operation: "attach",
                    reason: "the target is stopped by job control",
                });
            }
            // A signal-delivery stop can win the race with PTRACE_INTERRUPT.
            // Forward it instead of dropping it, then keep waiting for the
            // interrupt event stop.
            let signal = libc::WSTOPSIG(status);
            forwarded = forwarded.saturating_add(1);
            if forwarded > MAX_SIGNAL_STOPS {
                return Err(SysError::CallFailed(CallStatus::Signal(signal)));
            }
            resume(tid, signal)?;
            continue;
        }
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            return Err(SysError::TargetExited);
        }
    }
}

/// Returns `true` for the signals that stand in for a CPU or Windows exception.
///
/// These are the synchronous faults a called function can raise. A fault that
/// keeps recurring at the same instruction is not being resolved by forwarding
/// it, so it is treated differently from a one-off or benign signal.
fn is_fault_signal(signal: libc::c_int) -> bool {
    signal == libc::SIGSEGV
        || signal == libc::SIGBUS
        || signal == libc::SIGILL
        || signal == libc::SIGFPE
}

/// Tracks consecutive identical fault-signal stops within one call wait.
///
/// A fault the target resolves makes progress: it either advances the
/// instruction pointer, or — for a probe loop that re-executes one instruction,
/// such as a `__chkstk` stack probe or any other demand-commit scheme —
/// advances the faulting address while the instruction pointer stays put. Only
/// a fault that recurs with the same signal at the same instruction *and* the
/// same faulting address is making no progress; after [`MAX_FAULT_REPEATS`]
/// such identical stops the wait gives up with
/// [`CallStatus::UndispatchedException`] instead of forwarding the fault up to
/// [`MAX_SIGNAL_STOPS`] times and reporting a bare signal.
#[derive(Default)]
struct FaultTracker {
    last: Option<(libc::c_int, u64, u64)>,
    repeats: usize,
}

impl FaultTracker {
    /// Records a fault that stopped at `rip` accessing `address`, and returns
    /// `true` once the same fault has recurred unchanged past
    /// [`MAX_FAULT_REPEATS`]. A different signal, instruction, or faulting
    /// address is progress and starts a new run.
    fn is_wedged(&mut self, signal: libc::c_int, rip: u64, address: u64) -> bool {
        let key = (signal, rip, address);
        if self.last == Some(key) {
            self.repeats = self.repeats.saturating_add(1);
        } else {
            self.last = Some(key);
            self.repeats = 1;
        }
        self.repeats > MAX_FAULT_REPEATS
    }

    /// Clears the tracker after a forwarded non-fault signal, so only an
    /// uninterrupted run of identical faults wedges a call.
    fn reset(&mut self) {
        self.last = None;
        self.repeats = 0;
    }
}

/// Waits for the hardware breakpoint at the interrupted instruction.
///
/// `frame` is the address of the synthetic return address. A real return has
/// already popped it, so the callee's stack pointer is above `frame`; a hit at
/// or below `frame` means the callee executed the interrupted instruction
/// itself. That instruction is stepped over with the resume flag and the wait
/// continues. The check is deliberately a comparison rather than an exact
/// value so it also covers callee-cleanup x86 conventions (`ret N`).
pub(crate) fn wait_for_breakpoint(
    tid: libc::pid_t,
    breakpoint: u64,
    slot: u8,
    frame: u64,
) -> Result<(), SysError> {
    let mut forwarded = 0usize;
    let mut early = 0usize;
    let mut faults = FaultTracker::default();
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` is a valid, writable `c_int`; `tid` is the traced
        // thread owned by this process.
        let result = unsafe { libc::waitpid(tid, &mut status, libc::__WALL) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(platform("waitpid", &error));
        }
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            return Err(SysError::CallFailed(CallStatus::Exited));
        }
        if !libc::WIFSTOPPED(status) {
            continue;
        }
        let signal = libc::WSTOPSIG(status);
        if signal == libc::SIGTRAP && is_breakpoint_hit(tid, breakpoint, slot) {
            let registers = get_registers(tid)?;
            if registers.rsp > frame {
                return Ok(());
            }
            early = early.saturating_add(1);
            if early > MAX_EARLY_BREAKPOINT_STOPS {
                return Err(SysError::CallFailed(CallStatus::Signal(signal)));
            }
            let mut stepped = registers;
            stepped.eflags |= EFLAGS_RF;
            set_registers(tid, &stepped)?;
            resume(tid, 0)?;
            continue;
        }
        if is_event_stop(status) {
            // A group-stop (or an interrupt from another tracer) is not a
            // signal-delivery stop; forwarding it would either re-stop the
            // tracee or inject a real SIGTRAP. Abort so the restore path runs.
            return Err(SysError::CallFailed(CallStatus::Signal(signal)));
        }
        // A fault that keeps recurring unchanged — same signal, same
        // instruction, same faulting address — is not being resolved by
        // forwarding it, and the call will never reach the return breakpoint.
        // Fail fast with a status that names the cause rather than grinding to
        // `MAX_SIGNAL_STOPS` and reporting a bare signal. The most common cause
        // is calling into a Wine client whose exceptions the runtime must
        // dispatch through `ptrace` while this library holds the thread (see
        // `CallStatus::UndispatchedException`). The faulting address is part of
        // the identity so a probe loop whose address advances under one fixed
        // instruction (a `__chkstk`-style stack probe, say) is seen as progress
        // and forwarded as before, not mistaken for a wedged exception.
        if is_fault_signal(signal) {
            let rip = get_registers(tid)?.rip;
            let info = get_siginfo(tid)?;
            // SAFETY: `info` is a `siginfo_t` filled by a successful
            // PTRACE_GETSIGINFO on a fault-signal stop (`is_fault_signal`
            // holds), so the kernel populated the sigfault fields and
            // `si_addr` reads the faulting-address member of the union.
            let address = unsafe { info.si_addr() } as u64;
            if faults.is_wedged(signal, rip, address) {
                return Err(SysError::CallFailed(CallStatus::UndispatchedException(
                    signal,
                )));
            }
        } else {
            faults.reset();
        }
        // Forward signal-delivery stops to the target. A signal that repeats
        // forever must not hang the caller.
        forwarded = forwarded.saturating_add(1);
        if forwarded > MAX_SIGNAL_STOPS {
            return Err(SysError::CallFailed(CallStatus::Signal(signal)));
        }
        resume(tid, signal)?;
    }
}

/// Returns `true` when the current stop is the call-return breakpoint.
pub(crate) fn is_breakpoint_hit(tid: libc::pid_t, breakpoint: u64, slot: u8) -> bool {
    let info = match get_siginfo(tid) {
        Ok(info) => info,
        // A group-stop has no signal information; it cannot be our trap.
        Err(_) => return false,
    };
    if info.si_code != TRAP_HWBKPT {
        return false;
    }
    let registers = match get_registers(tid) {
        Ok(registers) => registers,
        Err(_) => return false,
    };
    if registers.rip != breakpoint {
        return false;
    }
    match peek_user(tid, DR6_OFFSET) {
        Ok(dr6) => debug::is_hit(dr6, slot),
        Err(_) => false,
    }
}

/// Restores every saved register set and detaches.
///
/// All steps are attempted even when an earlier one fails; the first failure
/// is returned. A target that is already gone (`ESRCH`) needs no restore.
pub(crate) fn restore_and_detach(
    tid: libc::pid_t,
    registers: &libc::user_regs_struct,
    fp: Option<&FpState>,
    debug_state: &DebugState,
    deliver: libc::c_int,
) -> Result<(), SysError> {
    let mut failures = Failures::default();
    failures.record(ignore_exited(restore_debug_state(tid, debug_state)));
    if let Some(fp) = fp {
        failures.record(ignore_exited(set_fp_state(tid, fp)));
    }
    failures.record(ignore_exited(set_registers(tid, registers)));
    failures.record(detach_with_signal(tid, deliver));
    failures.into_result()
}

/// Restores the debug registers, clearing `DR6` before touching `DR7`.
///
/// Clearing the breakpoint-status bits first keeps them from being carried
/// into the re-armed state; the saved `DR6` is restored last.
pub(crate) fn restore_debug_state(tid: libc::pid_t, saved: &DebugState) -> Result<(), SysError> {
    let mut failures = Failures::default();
    failures.record(poke_user(tid, DR6_OFFSET, 0, "PTRACE_POKEUSER(DR6)"));
    failures.record(poke_user(
        tid,
        DR7_OFFSET,
        saved.dr7,
        "PTRACE_POKEUSER(DR7)",
    ));
    for (index, value) in saved.slots.iter().enumerate() {
        failures.record(poke_user(
            tid,
            debug_register_offset(u8::try_from(index).unwrap_or(0)),
            *value,
            "PTRACE_POKEUSER(DR0-DR3)",
        ));
    }
    failures.record(poke_user(
        tid,
        DR6_OFFSET,
        saved.dr6,
        "PTRACE_POKEUSER(DR6)",
    ));
    failures.into_result()
}

/// Detaches the tracee with signal 0.
pub(crate) fn detach(tid: libc::pid_t) -> Result<(), SysError> {
    detach_with_signal(tid, 0)
}

/// Detaches the tracee, delivering `signal` if it is non-zero.
///
/// `PTRACE_DETACH` returns `ESRCH` both when the tracee is gone and when it is
/// not stopped. The two cases are distinguished here so a target that is still
/// running is reported instead of being treated as detached.
pub(crate) fn detach_with_signal(tid: libc::pid_t, signal: libc::c_int) -> Result<(), SysError> {
    let data = usize::try_from(signal).unwrap_or(0);
    let detach = || ptrace_raw(libc::PTRACE_DETACH, tid, 0, data, "PTRACE_DETACH");
    match detach() {
        Ok(_) => Ok(()),
        Err(error) if is_esrch(&error) => {
            let mut status: libc::c_int = 0;
            // SAFETY: `status` is writable and `tid` is the traced thread.
            let reaped = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
            if reaped == tid {
                if !libc::WIFSTOPPED(status) {
                    return Ok(());
                }
                // A stop was pending after all; retry the detach once.
                match detach() {
                    Ok(_) => Ok(()),
                    Err(retry) if is_esrch(&retry) => Err(retry),
                    Err(retry) => Err(retry),
                }
            } else if reaped < 0 {
                // ECHILD: the tracee is no longer our child.
                Ok(())
            } else {
                // The task exists but is running, so it was not detached.
                Err(error)
            }
        }
        Err(error) => Err(error),
    }
}

/// Resumes the tracee, delivering `signal` if it is non-zero.
pub(crate) fn resume(tid: libc::pid_t, signal: libc::c_int) -> Result<(), SysError> {
    let data = usize::try_from(signal).unwrap_or(0);
    ptrace_raw(libc::PTRACE_CONT, tid, 0, data, "PTRACE_CONT").map(|_| ())
}

/// Reads the general-purpose registers.
pub(crate) fn get_registers(tid: libc::pid_t) -> Result<libc::user_regs_struct, SysError> {
    let mut registers = MaybeUninit::<libc::user_regs_struct>::uninit();
    ptrace_raw(
        libc::PTRACE_GETREGS,
        tid,
        0,
        registers.as_mut_ptr() as usize,
        "PTRACE_GETREGS",
    )?;
    // SAFETY: a successful PTRACE_GETREGS initializes the whole
    // `user_regs_struct` with integer values.
    Ok(unsafe { registers.assume_init() })
}

/// Writes the general-purpose registers.
pub(crate) fn set_registers(
    tid: libc::pid_t,
    registers: &libc::user_regs_struct,
) -> Result<(), SysError> {
    let data = std::ptr::from_ref(registers) as usize;
    ptrace_raw(libc::PTRACE_SETREGS, tid, 0, data, "PTRACE_SETREGS").map(|_| ())
}

/// Reads the signal information for the current stop.
pub(crate) fn get_siginfo(tid: libc::pid_t) -> Result<libc::siginfo_t, SysError> {
    let mut info = MaybeUninit::<libc::siginfo_t>::zeroed();
    ptrace_raw(
        libc::PTRACE_GETSIGINFO,
        tid,
        0,
        info.as_mut_ptr() as usize,
        "PTRACE_GETSIGINFO",
    )?;
    // SAFETY: the buffer was zero-initialized and a successful
    // PTRACE_GETSIGINFO fills the whole `siginfo_t`.
    Ok(unsafe { info.assume_init() })
}

/// Returns the cached floating-point layout, probing it on first use.
fn fp_layout(tid: libc::pid_t) -> Result<FpLayout, SysError> {
    if let Some(layout) = FP_LAYOUT.get() {
        return Ok(*layout);
    }
    let layout = probe_fp_layout(tid)?;
    // A concurrent probe installs the same host-wide value.
    let _ = FP_LAYOUT.set(layout);
    Ok(layout)
}

/// Probes the kernel for the real user-xstate size.
///
/// A too-small request is silently truncated by the kernel (the returned
/// `iov_len` is clamped), while `PTRACE_SETREGSET` later requires exactly the
/// architectural size, so the size must be learned rather than guessed.
fn probe_fp_layout(tid: libc::pid_t) -> Result<FpLayout, SysError> {
    let mut buffer = AlignedBuf::new(XSTATE_MAX_SIZE)?;
    let mut iovec = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: XSTATE_MAX_SIZE,
    };
    match regset_request(
        libc::PTRACE_GETREGSET,
        tid,
        NT_X86_XSTATE,
        &mut iovec,
        "PTRACE_GETREGSET",
    ) {
        Ok(()) => {
            if iovec.iov_len == 0 || iovec.iov_len >= XSTATE_MAX_SIZE {
                return Err(SysError::Unsupported {
                    operation: "PTRACE_GETREGSET",
                    reason: "the user xstate area is empty or exceeds the 64 KiB probe buffer",
                });
            }
            Ok(FpLayout::Xstate(iovec.iov_len))
        }
        Err(SysError::Platform(failure)) if unsupported_regset(failure.code()) => {
            Ok(FpLayout::Legacy)
        }
        Err(error) => Err(error),
    }
}

/// Returns `true` when the kernel does not provide the extended xstate set.
fn unsupported_regset(code: i64) -> bool {
    code == i64::from(libc::EINVAL)
        || code == i64::from(libc::EOPNOTSUPP)
        || code == i64::from(libc::ENODEV)
}

/// Reads the floating-point/SIMD state using the probed layout.
pub(crate) fn get_fp_state(tid: libc::pid_t) -> Result<FpState, SysError> {
    let (regset, len) = match fp_layout(tid)? {
        FpLayout::Xstate(size) => (NT_X86_XSTATE, size),
        FpLayout::Legacy => (NT_PRFPREG, FPREGSET_SIZE),
    };
    let mut buffer = AlignedBuf::new(len)?;
    let mut iovec = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: len,
    };
    regset_request(
        libc::PTRACE_GETREGSET,
        tid,
        regset,
        &mut iovec,
        "PTRACE_GETREGSET",
    )?;
    if iovec.iov_len != len {
        return Err(SysError::Unsupported {
            operation: "PTRACE_GETREGSET",
            reason: "the kernel returned a different floating-point state size than the probe",
        });
    }
    Ok(FpState {
        buffer,
        len,
        regset,
    })
}

/// Writes the saved floating-point/SIMD state.
pub(crate) fn set_fp_state(tid: libc::pid_t, state: &FpState) -> Result<(), SysError> {
    let mut iovec = libc::iovec {
        iov_base: state.buffer.as_ptr().cast_mut().cast(),
        iov_len: state.len,
    };
    regset_request(
        libc::PTRACE_SETREGSET,
        tid,
        state.regset,
        &mut iovec,
        "PTRACE_SETREGSET",
    )
}

/// Performs one `PTRACE_{GET,SET}REGSET` call.
fn regset_request(
    request: libc::c_uint,
    tid: libc::pid_t,
    regset: u32,
    iovec: &mut libc::iovec,
    operation: &'static str,
) -> Result<(), SysError> {
    let data = iovec as *mut libc::iovec as usize;
    let address = usize::try_from(regset).unwrap_or(0);
    ptrace_raw(request, tid, address, data, operation).map(|_| ())
}

/// Reads the four breakpoint slots plus `DR6` and `DR7`.
///
/// `DR4`/`DR5` alias `DR6`/`DR7` on CPUs without debug extensions and are not
/// writable through `ptrace`, so they are not saved.
pub(crate) fn read_debug_state(tid: libc::pid_t) -> Result<DebugState, SysError> {
    let mut slots = [0u64; 4];
    for (index, slot) in slots.iter_mut().enumerate() {
        *slot = peek_user(tid, debug_register_offset(u8::try_from(index).unwrap_or(0)))?;
    }
    Ok(DebugState {
        slots,
        dr6: peek_user(tid, DR6_OFFSET)?,
        dr7: peek_user(tid, DR7_OFFSET)?,
    })
}

/// Reads one word from `struct user`.
pub(crate) fn peek_user(tid: libc::pid_t, offset: usize) -> Result<u64, SysError> {
    let value = ptrace_raw(libc::PTRACE_PEEKUSER, tid, offset, 0, "PTRACE_PEEKUSER")?;
    Ok(value as u64)
}

/// Writes one word to `struct user`.
pub(crate) fn poke_user(
    tid: libc::pid_t,
    offset: usize,
    value: u64,
    operation: &'static str,
) -> Result<(), SysError> {
    let data = usize::try_from(value).unwrap_or(usize::MAX);
    ptrace_raw(libc::PTRACE_POKEUSER, tid, offset, data, operation).map(|_| ())
}

/// Issues one `ptrace` request.
///
/// `address` and `data` are interpreted by the request; their types follow the
/// kernel ABI (`struct user` offset plus a value or pointer encoded as `usize`).
pub(crate) fn ptrace_raw(
    request: libc::c_uint,
    tid: libc::pid_t,
    address: usize,
    data: usize,
    operation: &'static str,
) -> Result<libc::c_long, SysError> {
    // SAFETY: every caller matches the request with the documented argument
    // layout. `address` is either 0, a `struct user` byte offset, or a regset
    // identifier; `data` is either 0, a signal number, or a pointer to a
    // suitably sized and initialized object owned by the caller.
    let result = unsafe {
        libc::ptrace(
            request,
            tid,
            address as *mut libc::c_void,
            data as *mut libc::c_void,
        )
    };
    if result == -1 {
        let error = io::Error::last_os_error();
        if let Some(code) = error.raw_os_error()
            && code != 0
        {
            return Err(SysError::Platform(OsFailure::new(
                operation,
                i64::from(code),
            )));
        }
    }
    Ok(result)
}

/// Returns `true` when `DR7` is unavailable because the thread is gone.
pub(crate) fn is_esrch(error: &SysError) -> bool {
    matches!(error, SysError::Platform(failure) if failure.code() == i64::from(libc::ESRCH))
}

/// Treats a target that no longer exists as already restored.
pub(crate) fn ignore_exited(result: Result<(), SysError>) -> Result<(), SysError> {
    match result {
        Err(error) if is_esrch(&error) => Ok(()),
        other => other,
    }
}

/// Rejects a target whose CET shadow stack is enabled.
///
/// The fake-return technique only writes the normal stack, so the callee's
/// `ret` would not match a shadow-stack entry.
pub(crate) fn check_shadow_stack(pid: u32) -> Result<(), SysError> {
    let path = format!("/proc/{pid}/status");
    let status = match std::fs::read_to_string(&path) {
        Ok(status) => status,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(SysError::TargetExited);
        }
        Err(error) => return Err(platform("read /proc/<pid>/status", &error)),
    };
    if shadow_stack_enabled(&status) {
        return Err(SysError::Unsupported {
            operation: "remote call",
            reason: "the target has CET shadow stack (SHSTK) enabled",
        });
    }
    Ok(())
}

/// Parses `x86_Thread_features` and `x86_Thread_features_locked`.
///
/// Bit 0 is `SHSTK`. The kernel prints a hexadecimal mask; an empty value
/// means no thread feature is enabled.
fn shadow_stack_enabled(status: &str) -> bool {
    status
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| {
            let key = key.trim();
            key == "x86_Thread_features" || key == "x86_Thread_features_locked"
        })
        .any(|(_, value)| {
            let value = value.trim();
            if value.is_empty() {
                return false;
            }
            if value
                .split_whitespace()
                .any(|token| token.eq_ignore_ascii_case("shstk"))
            {
                return true;
            }
            let digits = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
                .unwrap_or(value);
            u64::from_str_radix(digits, 16).is_ok_and(|mask| mask & 1 != 0)
        })
}

/// Verifies that `address` is in an executable region.
pub(crate) fn ensure_executable(
    regions: &RegionMap,
    address: u64,
    reason: &'static str,
) -> Result<(), SysError> {
    match regions.find(Address::new(address)) {
        Some(region) if region.is_executable() => Ok(()),
        Some(_) => Err(SysError::InvalidAddress { address, reason }),
        None => Err(SysError::InvalidAddress {
            address,
            reason: "the address is not in a mapped region",
        }),
    }
}

/// Verifies that the whole frame is in the interrupted stack region and writable.
///
/// The frame must be in the same region as `saved_sp`: a frame that crosses into
/// an adjacent writable mapping would otherwise pass the writability checks and
/// corrupt that mapping.
pub(crate) fn ensure_frame(
    regions: &RegionMap,
    frame: u64,
    end: u64,
    saved_sp: u64,
) -> Result<(), SysError> {
    let Some(region) = regions.find(Address::new(frame)) else {
        return Err(SysError::InvalidAddress {
            address: frame,
            reason: "the call frame is not in a mapped region",
        });
    };
    if !region.contains(Address::new(saved_sp)) {
        return Err(SysError::InvalidAddress {
            address: frame,
            reason: "the call frame is not in the stack region",
        });
    }
    if !region.is_writable() {
        return Err(SysError::InvalidAddress {
            address: frame,
            reason: "the call frame is not writable",
        });
    }
    if frame.saturating_sub(region.base().get()) < STACK_HEADROOM {
        return Err(SysError::InvalidAddress {
            address: frame,
            reason: "there is not enough stack headroom below the call frame",
        });
    }
    if end > region.end().get() {
        return Err(SysError::InvalidAddress {
            address: frame,
            reason: "the call frame crosses a region boundary",
        });
    }
    Ok(())
}

/// Returns `DR0`–`DR3` offset for `slot`.
pub(crate) fn debug_register_offset(slot: u8) -> usize {
    DEBUG_REGISTER_BASE + usize::from(slot) * 8
}

/// Returns the stop signal to deliver when detaching after a failed call.
///
/// Only a genuine signal-delivery stop carries a signal worth forwarding:
/// `SIGTRAP` is either our own breakpoint or a trap event, and job-control
/// signals must not be re-delivered.
fn deliver_on_detach(result: &Result<u64, SysError>) -> libc::c_int {
    match result {
        Err(SysError::CallFailed(CallStatus::Signal(signal)))
            if *signal != libc::SIGTRAP && !is_group_stop_signal(*signal) =>
        {
            *signal
        }
        _ => 0,
    }
}

/// Returns `true` when `status` reports a `PTRACE_EVENT_STOP`.
pub(crate) fn is_event_stop(status: libc::c_int) -> bool {
    (status >> 16) == PTRACE_EVENT_STOP
}

/// Returns `true` for the job-control signals that arrive as group-stops.
fn is_group_stop_signal(signal: libc::c_int) -> bool {
    signal == libc::SIGSTOP
        || signal == libc::SIGTSTP
        || signal == libc::SIGTTIN
        || signal == libc::SIGTTOU
}

/// Builds a platform error from an `io::Error`.
pub(crate) fn platform(operation: &'static str, error: &io::Error) -> SysError {
    SysError::Platform(OsFailure::new(
        operation,
        error.raw_os_error().map_or(-1, i64::from),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_stack_fields_are_parsed() {
        assert!(!shadow_stack_enabled("Name:\tfixture\n"));
        assert!(!shadow_stack_enabled("x86_Thread_features:\n"));
        assert!(!shadow_stack_enabled("x86_Thread_features:\t0\n"));
        assert!(shadow_stack_enabled("x86_Thread_features:\t1\n"));
        assert!(shadow_stack_enabled("x86_Thread_features:\t5\n"));
        assert!(shadow_stack_enabled("x86_Thread_features:\t0x1\n"));
        assert!(shadow_stack_enabled("x86_Thread_features_locked:\t1\n"));
        assert!(shadow_stack_enabled("x86_Thread_features:\tshstk\n"));
    }

    #[test]
    fn aligned_xstate_buffer_is_aligned_and_zeroed() {
        let mut buffer = AlignedBuf::new(2696).expect("buffer");
        assert_eq!(buffer.as_ptr() as usize % XSTATE_ALIGN, 0);
        // SAFETY: the buffer is valid for 2696 bytes and was zero-initialized.
        unsafe {
            assert_eq!(*buffer.as_mut_ptr(), 0);
        }
    }

    fn fp_state(regset: u32, len: usize) -> FpState {
        FpState {
            buffer: AlignedBuf::new(len).expect("buffer"),
            len,
            regset,
        }
    }

    #[test]
    fn the_test_push_is_what_st0_reads() {
        let mut state = FpState::zeroed_legacy();
        assert_eq!(state.st0(), None);
        state.push_st0_for_tests([9; 10]);
        assert_eq!(state.st0(), Some([9; 10]));
    }

    #[test]
    fn xmm_registers_are_written_low_half_and_mark_sse_in_use() {
        let mut state = fp_state(NT_X86_XSTATE, 832);
        state.bytes_mut()[FXSAVE_XMM + 40..FXSAVE_XMM + 48].fill(0xEE);
        state.set_xmm_low(2, 0x1122_3344_5566_7788);
        assert_eq!(state.xmm_low(2), 0x1122_3344_5566_7788);
        assert_eq!(state.xmm_low(0), 0);
        // The upper half of the register is cleared.
        assert!(
            state.bytes()[FXSAVE_XMM + 40..FXSAVE_XMM + 48]
                .iter()
                .all(|byte| *byte == 0)
        );
        let header = &state.bytes()[XSAVE_XSTATE_BV..XSAVE_XSTATE_BV + 8];
        assert_eq!(
            u64::from_le_bytes(header.try_into().expect("8 bytes")),
            XSTATE_SSE
        );
        let copy = state.duplicate().expect("copy");
        assert_eq!(copy.bytes(), state.bytes());
        assert_eq!((copy.len, copy.regset), (832, NT_X86_XSTATE));

        // The legacy set has no XSAVE header to mark.
        let mut legacy = fp_state(NT_PRFPREG, FPREGSET_SIZE);
        legacy.set_xmm_low(0, 5);
        assert_eq!(legacy.xmm_low(0), 5);
    }

    #[test]
    fn st0_is_read_only_while_its_tag_holds_a_value() {
        let mut state = fp_state(NT_PRFPREG, FPREGSET_SIZE);
        // One push onto an empty stack at TOP 0 leaves TOP at 7.
        state.bytes_mut()[FXSAVE_FSW..FXSAVE_FSW + 2].copy_from_slice(&(7u16 << 11).to_le_bytes());
        let value = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        state.bytes_mut()[FXSAVE_ST0..FXSAVE_ST0 + 10].copy_from_slice(&value);
        assert_eq!(state.st0(), None);
        state.bytes_mut()[FXSAVE_FTW] = 1 << 6;
        assert_eq!(state.st0(), None, "another register's tag is not ST0's");
        state.bytes_mut()[FXSAVE_FTW] = 1 << 7;
        assert_eq!(state.st0(), Some(value));
        state.empty_x87_stack();
        assert_eq!(state.st0(), None);
    }

    #[test]
    fn native_declarations_are_checked_before_anything_is_saved() {
        use crate::types::Float;

        let wide = Signature {
            wide_arguments: &[0],
            ..Signature::default()
        };
        let none = Prototype::new();
        assert!(matches!(
            native_classes(&[1], &wide, &none, 0),
            Err(SysError::Unsupported { .. })
        ));
        let float = Signature {
            float_arguments: &[(0, Float::F32)],
            ..Signature::default()
        };
        assert!(matches!(
            native_classes(&[0; MAX_ARGUMENTS + 1], &float, &none, 0),
            Err(SysError::InvalidArgument {
                index: MAX_ARGUMENTS,
                ..
            })
        ));
        assert!(matches!(
            native_classes(&[1 << 32], &float, &none, 0),
            Err(SysError::InvalidArgument { index: 0, .. })
        ));
        let classes =
            native_classes(&[u64::from(1.0f32.to_bits()), 7], &float, &none, 0).expect("valid");
        assert_eq!(classes.sysv(&[1, 7], &crate::types::NO_STRUCTS).vectors, 1);
        // Without floating-point declarations the seventh argument stays a
        // stack argument, as in 0.5.0.
        assert!(native_classes(&[0; MAX_ARGUMENTS + 1], &Signature::default(), &none, 0).is_ok());
    }

    #[test]
    fn unsupported_regset_codes_are_recognized() {
        assert!(unsupported_regset(i64::from(libc::EINVAL)));
        assert!(unsupported_regset(i64::from(libc::EOPNOTSUPP)));
        assert!(unsupported_regset(i64::from(libc::ENODEV)));
        assert!(!unsupported_regset(i64::from(libc::EPERM)));
    }

    #[test]
    fn debug_register_offsets_are_ordered() {
        assert_eq!(debug_register_offset(0), DEBUG_REGISTER_BASE);
        assert_eq!(debug_register_offset(3), DEBUG_REGISTER_BASE + 24);
        assert_eq!(DR6_OFFSET, DEBUG_REGISTER_BASE + 48);
        assert_eq!(DR7_OFFSET, DEBUG_REGISTER_BASE + 56);
    }

    #[test]
    fn only_synchronous_faults_count_as_faults() {
        assert!(is_fault_signal(libc::SIGSEGV));
        assert!(is_fault_signal(libc::SIGBUS));
        assert!(is_fault_signal(libc::SIGILL));
        assert!(is_fault_signal(libc::SIGFPE));
        assert!(!is_fault_signal(libc::SIGTRAP));
        assert!(!is_fault_signal(libc::SIGALRM));
        assert!(!is_fault_signal(libc::SIGCHLD));
        assert!(!is_fault_signal(libc::SIGWINCH));
    }

    #[test]
    fn a_fault_repeating_unchanged_wedges_the_call() {
        let mut tracker = FaultTracker::default();
        // The first `MAX_FAULT_REPEATS` identical stops are tolerated so a
        // fault the target resolves in a delivery or two is not misreported.
        for _ in 0..MAX_FAULT_REPEATS {
            assert!(!tracker.is_wedged(libc::SIGSEGV, 0x4010, 0x9000));
        }
        assert!(tracker.is_wedged(libc::SIGSEGV, 0x4010, 0x9000));
    }

    #[test]
    fn an_advancing_fault_address_is_progress() {
        // A probe loop (for example `__chkstk`) faults at one fixed instruction
        // while the faulting address walks the stack a page at a time. Each
        // page is committed and resolved, so no matter how many pages it
        // touches this must never be mistaken for a wedged, undispatched
        // exception.
        let mut tracker = FaultTracker::default();
        let mut address = 0x20_0000u64;
        for _ in 0..MAX_FAULT_REPEATS * 4 {
            assert!(!tracker.is_wedged(libc::SIGSEGV, 0x4010, address));
            address -= 0x1000;
        }
    }

    #[test]
    fn a_different_instruction_resets_the_run() {
        let mut tracker = FaultTracker::default();
        for _ in 0..MAX_FAULT_REPEATS {
            assert!(!tracker.is_wedged(libc::SIGSEGV, 0x4010, 0x9000));
        }
        // A fault at a different instruction is progress: the run of identical
        // faults is broken and the count starts over.
        assert!(!tracker.is_wedged(libc::SIGSEGV, 0x4020, 0x9000));
        for _ in 0..MAX_FAULT_REPEATS - 1 {
            assert!(!tracker.is_wedged(libc::SIGSEGV, 0x4020, 0x9000));
        }
        assert!(tracker.is_wedged(libc::SIGSEGV, 0x4020, 0x9000));
    }

    #[test]
    fn a_different_fault_signal_resets_the_run() {
        let mut tracker = FaultTracker::default();
        for _ in 0..MAX_FAULT_REPEATS {
            assert!(!tracker.is_wedged(libc::SIGSEGV, 0x4010, 0x9000));
        }
        // Same instruction and address, different signal: not the same fault.
        assert!(!tracker.is_wedged(libc::SIGBUS, 0x4010, 0x9000));
    }

    #[test]
    fn an_explicit_reset_clears_the_run() {
        let mut tracker = FaultTracker::default();
        for _ in 0..MAX_FAULT_REPEATS {
            assert!(!tracker.is_wedged(libc::SIGSEGV, 0x4010, 0x9000));
        }
        tracker.reset();
        assert!(!tracker.is_wedged(libc::SIGSEGV, 0x4010, 0x9000));
    }
}
