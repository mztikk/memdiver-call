//! Native Linux `x86_64` caller into a Windows PE hosted by Wine, 32- or
//! 64-bit.
//!
//! Wine runs PE code natively on a Linux thread and maps the PE image at its
//! Windows virtual addresses, so a normal Linux `ptrace` attachment can
//! redirect the thread's instruction and stack pointer exactly as it would for
//! a native process. A 32-bit PE runs in 32-bit compatibility mode
//! (`CS = 0x23`); a 64-bit PE runs in 64-bit mode (`CS = 0x33`), like Wine's
//! own Unix-side code.
//!
//! The target must be **the process that hosts the PE**, not the `wine`
//! launcher. A `wine` launcher forks the PE host and the host is often
//! reparented to `init`; a caller that spawns Wine should set
//! `PR_SET_CHILD_SUBREAPER` so the PE host stays traceable under Yama.
//!
//! # Safe points
//!
//! A thread stopped inside a Wine syscall is in Wine's Unix-side code, on
//! Wine's own stack; redirecting it to PE code is invalid. A safe point is an
//! instruction address in PE code that the game's main thread reaches
//! regularly, for example the instruction after `SwapBuffers` returns or a
//! per-frame tick entry. The backend arms a hardware execution breakpoint at
//! that address, resumes the thread until it arrives, and then performs the
//! call. The same breakpoint catches the return. Without a safe point the
//! backend only calls when the initial stop already happens to be in PE code.
//!
//! A 32-bit target tells PE code apart by the code segment. A 64-bit target
//! cannot, because Wine's Unix side is 64-bit too: there the stop address
//! must lie inside a mapped 64-bit PE image, the `SizeOfImage` span of the
//! nearest file-backed PE header at or below it, whose headers must name an
//! `x86_64` PE32+ image.
//!
//! # Floating-point values
//!
//! A 32-bit target takes floating-point arguments as stack slots and returns
//! `float` and `double` in `ST0`; a 64-bit target takes arguments 0-3 in the
//! vector register of their position and returns in `XMM0`. The backend
//! writes and reads those registers through the thread's floating-point
//! register set: a copy of the saved set carries the call's vector arguments,
//! or, for every 32-bit call, an emptied `x87` stack as the convention
//! requires, and the saved set is written back afterwards on every path.

use std::io;
use std::time::{Duration, Instant};

use memdiver::{Address, Process, RegionMap};

use crate::debug;
use crate::error::{CallOutcome, CallStatus, SysError};
use crate::frame_win64;
use crate::frame_x86;
use crate::linux::{self, DebugState, FpState};
use crate::structs::{round_up, store_low};
use crate::types::{Classes, Float, Prototype, Signature, struct_bytes};
use crate::win64_args::Win64;
use crate::x86_args::{self, X86Abi, X86Layout};
use crate::x87;
use crate::{Abi, Failures, MAX_ARGUMENTS};

/// `CS` value while executing 32-bit compatibility-mode code.
const CS_I386: u64 = 0x23;

/// `CS` value while executing 64-bit code.
const CS_AMD64: u64 = 0x33;

/// Direction flag: the ABI requires `DF = 0` at function entry.
const EFLAGS_DF: u64 = 1 << 10;

/// Trap flag: a called function must not single-step the target.
const EFLAGS_TF: u64 = 1 << 8;

/// How often the safe-point wait re-checks for a stop.
const POLL_INTERVAL: Duration = Duration::from_micros(200);

/// `IMAGE_FILE_MACHINE_I386`.
const MACHINE_I386: u16 = 0x014c;

/// `IMAGE_FILE_MACHINE_AMD64`.
const MACHINE_AMD64: u16 = 0x8664;

/// `IMAGE_NT_OPTIONAL_HDR32_MAGIC`.
const MAGIC_PE32: u16 = 0x10b;

/// `IMAGE_NT_OPTIONAL_HDR64_MAGIC`.
const MAGIC_PE32_PLUS: u16 = 0x20b;

/// The bitness of a Windows PE hosted by Wine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WineBitness {
    /// A 32-bit (`x86`, PE32) image running in compatibility mode.
    Bits32,
    /// A 64-bit (`x86_64`, PE32+) image.
    Bits64,
}

/// A detected Windows PE main module loaded into a Wine process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WineTarget {
    module_base: u64,
    bitness: WineBitness,
}

impl WineTarget {
    /// Returns the load address of the PE main module.
    #[must_use]
    pub const fn module_base(self) -> u64 {
        self.module_base
    }

    /// Returns whether the main module is a 32- or 64-bit image.
    #[must_use]
    pub const fn bitness(self) -> WineBitness {
        self.bitness
    }
}

/// One call request on a Windows PE under Wine.
#[derive(Clone, Copy, Debug)]
pub struct CallSpec<'a> {
    /// Function address in the Windows address space.
    pub function: u64,
    /// Argument values, one per declared argument.
    pub args: &'a [u64],
    /// Calling convention. A 64-bit target accepts only [`Abi::Auto`], the
    /// Microsoft x64 convention.
    pub abi: Abi,
    /// Declared argument and return types. Only a 32-bit target accepts
    /// 64-bit integer declarations (two stack slots each). Floating-point
    /// arguments are stack slots on a 32-bit target and the vector register
    /// of their position (`XMM0`-`XMM3`) or a stack slot on a 64-bit one; a
    /// floating-point result is read from `ST0` or `XMM0`.
    pub signature: Signature<'a>,
    /// Optional safe-point instruction address in PE code.
    pub safe_point: Option<u64>,
    /// Bound on the safe-point wait, not on the call itself.
    pub timeout: Duration,
}

/// An attached Wine process.
///
/// The value is a guard: dropping it without calling [`Attached::call`] or
/// [`Attached::detach`] detaches without reporting errors.
#[derive(Debug)]
pub struct Attached {
    tid: libc::pid_t,
    armed: bool,
    /// The debug-register state to restore if the call unwinds.
    debug: Option<DebugState>,
}

impl Attached {
    /// Runs one call with the convention of a target of `bitness`
    /// ([`WineTarget::bitness`]).
    ///
    /// When the request names a safe point, the thread is resumed until the
    /// hardware breakpoint at that address fires, then the call is made and
    /// the same breakpoint catches the return. Without one, the call is only
    /// made if the initial stop is already in PE code.
    ///
    /// The request's `timeout` bounds the safe-point wait, not the call
    /// itself.
    ///
    /// This is [`Attached::call_prototype`] without structs.
    pub fn call(self, process: &Process, bitness: WineBitness, spec: &CallSpec<'_>) -> CallOutcome {
        self.call_prototype(process, bitness, spec, &Prototype::new(), &mut [])
    }

    /// Runs one call like [`Attached::call`], with struct arguments, a
    /// struct return and a variadic parameter list declared in `prototype`.
    ///
    /// A struct argument's slot holds 0 and its bytes come from `prototype`.
    /// A 32-bit target copies it onto the stack; a 64-bit one passes a struct
    /// of 1, 2, 4 or 8 bytes as an integer and any other as the address of a
    /// copy in the call frame. A struct return is written into `result`,
    /// which must be exactly its size (and empty without one); a struct of
    /// 1, 2, 4 or 8 bytes comes back in `EDX:EAX` or `RAX`, any other through
    /// a buffer in the call frame whose address is the hidden first argument.
    /// The outcome's value is then 0.
    ///
    /// A 32-bit target refuses what MSVC and MinGW place differently: a
    /// struct argument to a `fastcall` function, a struct returned by a
    /// `thiscall` or `fastcall` function, and a returned struct that holds a
    /// single `float` or `double`. It also refuses a variadic function that
    /// is not `cdecl`.
    pub fn call_prototype(
        mut self,
        process: &Process,
        bitness: WineBitness,
        spec: &CallSpec<'_>,
        prototype: &Prototype<'_>,
        result: &mut [u8],
    ) -> CallOutcome {
        let outcome = match bitness {
            WineBitness::Bits32 => run::<I386>(&mut self, process, spec, prototype, result),
            WineBitness::Bits64 => run::<Amd64>(&mut self, process, spec, prototype, result),
        };
        self.armed = false;
        outcome
    }

    /// Detaches without running a call.
    ///
    /// # Errors
    ///
    /// Returns the operating-system failure when `PTRACE_DETACH` fails. A
    /// target that already exited is treated as detached, but a target that is
    /// merely running is reported instead.
    pub fn detach(mut self) -> Result<(), SysError> {
        self.armed = false;
        linux::detach(self.tid)
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        if self.armed {
            if let Some(debug) = &self.debug {
                let _ = linux::restore_debug_state(self.tid, debug);
            }
            let _ = linux::detach(self.tid);
        }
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
    let tid = linux::attach_thread(pid, tid)?;
    Ok(Attached {
        tid,
        armed: true,
        debug: None,
    })
}

/// Detects the Windows PE main module of the requested bitness in a Wine
/// process.
///
/// Scans the target's file-backed regions for a `.exe` file and parses the PE
/// header at the mapping base; the first executable of `bitness` is the main
/// module. Executables of the other bitness are not considered.
///
/// # Errors
///
/// Returns [`SysError::Unsupported`] when no PE main module of `bitness` is
/// found (naming the other bitness when the main module has it), and
/// [`SysError::Inspect`] when region enumeration fails.
pub fn detect(process: &Process, bitness: WineBitness) -> Result<WineTarget, SysError> {
    let executables = executables(process)?;
    if let Some(found) = executables
        .iter()
        .find(|candidate| candidate.bitness == bitness)
    {
        return Ok(*found);
    }
    let other = !executables.is_empty();
    let (operation, reason) = match bitness {
        WineBitness::Bits32 => (
            "RemoteCaller::open_wine",
            if other {
                "the target's main module is a 64-bit PE; open it as a 64-bit Wine target"
            } else {
                "no 32-bit Windows PE main module was found; is the target a Wine PE process?"
            },
        ),
        WineBitness::Bits64 => (
            "RemoteCaller::open_wine64",
            if other {
                "the target's main module is a 32-bit PE; open it as a 32-bit Wine target"
            } else {
                "no 64-bit Windows PE main module was found; is the target a Wine PE process?"
            },
        ),
    };
    Err(SysError::Unsupported { operation, reason })
}

/// Returns every mapped `.exe` PE image, 32- or 64-bit, in address order.
pub(crate) fn executables(process: &Process) -> Result<Vec<WineTarget>, SysError> {
    let regions = process
        .regions()
        .map_err(crate::inspect("Process::regions"))?;
    let mut found = Vec::new();
    for region in regions.iter() {
        let Some(path) = region.path() else {
            continue;
        };
        let is_exe = path
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
        if !is_exe || !region.is_readable() || region.size() < 0x40 {
            continue;
        }
        let base = region.base().get();
        let Some(header) = read_pe_header(process, base, region.size()) else {
            continue;
        };
        if let Some(bitness) = header.bitness() {
            found.push(WineTarget {
                module_base: base,
                bitness,
            });
        }
    }
    Ok(found)
}

/// The PE header fields the backend needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PeHeader {
    machine: u16,
    magic: u16,
    size_of_image: u32,
}

impl PeHeader {
    /// Returns the bitness when the machine and optional-header magic agree.
    pub(crate) fn bitness(self) -> Option<WineBitness> {
        match (self.machine, self.magic) {
            (MACHINE_I386, MAGIC_PE32) => Some(WineBitness::Bits32),
            (MACHINE_AMD64, MAGIC_PE32_PLUS) => Some(WineBitness::Bits64),
            _ => None,
        }
    }

    /// Parses the DOS and NT headers from bytes read at an image base.
    ///
    /// `dos` holds the first 64 bytes; `nt` holds the bytes at `e_lfanew`:
    /// the signature, the file header and the optional header through
    /// `SizeOfImage`.
    fn parse(dos: &[u8; 0x40], nt: &[u8; NT_BYTES]) -> Option<Self> {
        if &dos[0..2] != b"MZ" || &nt[0..4] != b"PE\0\0" {
            return None;
        }
        let machine = u16::from_le_bytes([nt[4], nt[5]]);
        let magic = u16::from_le_bytes([nt[24], nt[25]]);
        // `SizeOfImage` is at optional-header offset 56 in PE32 and PE32+.
        let size_of_image = u32::from_le_bytes([nt[80], nt[81], nt[82], nt[83]]);
        Some(Self {
            machine,
            magic,
            size_of_image,
        })
    }
}

/// Bytes read at `e_lfanew`: signature, file header, and the optional header
/// through `SizeOfImage`.
const NT_BYTES: usize = 4 + 20 + 60;

/// Reads the PE header at `base`, whose mapping is `mapped` bytes long.
fn read_pe_header(process: &Process, base: u64, mapped: u64) -> Option<PeHeader> {
    let mut dos = [0u8; 0x40];
    process.read(Address::new(base), &mut dos).ok()?;
    let e_lfanew = u64::from(u32::from_le_bytes([
        dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f],
    ]));
    if e_lfanew < 4 || e_lfanew + NT_BYTES as u64 > mapped {
        return None;
    }
    let mut nt = [0u8; NT_BYTES];
    process
        .read(Address::new(base.checked_add(e_lfanew)?), &mut nt)
        .ok()?;
    PeHeader::parse(&dos, &nt)
}

/// Returns `true` when `address` lies inside a mapped 64-bit PE image.
///
/// Wine maps only an image's header page from the file; the sections that
/// need copying, `.text` included, are anonymous mappings. The image holding
/// `address` therefore starts at the nearest file-backed PE header at or below
/// it, whose headers must name an `x86_64` PE32+ image whose `SizeOfImage`
/// span contains `address`.
fn in_pe64_image(process: &Process, regions: &RegionMap, address: u64) -> bool {
    if regions.find(Address::new(address)).is_none() {
        return false;
    }
    let all = regions.regions();
    let below = all.partition_point(|region| region.base().get() <= address);
    let candidates = all[..below]
        .iter()
        .rev()
        .filter(|region| region.path().is_some() && region.is_readable())
        .map(|region| (region.base().get(), region.size()));
    image64_contains(candidates, address, |base, size| {
        read_pe_header(process, base, size)
    })
}

/// Walks `candidates` (file-backed regions at or below `address`, highest
/// base first) to the nearest PE header and reports whether it names a 64-bit
/// image whose span holds `address`.
fn image64_contains(
    candidates: impl IntoIterator<Item = (u64, u64)>,
    address: u64,
    mut header_at: impl FnMut(u64, u64) -> Option<PeHeader>,
) -> bool {
    for (base, size) in candidates {
        let Some(offset) = address.checked_sub(base) else {
            continue;
        };
        // `SizeOfImage` is 32 bits wide, so no header further down can cover
        // `address`.
        if offset > u64::from(u32::MAX) {
            return false;
        }
        if let Some(header) = header_at(base, size) {
            return header.bitness() == Some(WineBitness::Bits64)
                && offset < u64::from(header.size_of_image);
        }
    }
    false
}

/// A call frame in the stopped thread's stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Frame {
    /// Address of the synthetic return address.
    frame: u64,
    /// First byte after the frame.
    end: u64,
    /// The 16-byte-aligned area above the stack arguments that holds the
    /// struct copies and the struct return buffer, when the call has any.
    area: u64,
}

/// Where a declared struct return comes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StructReturn {
    /// In the integer return register(s): `EDX:EAX` or `RAX`.
    Registers,
    /// In the buffer at this address, which the hidden pointer named.
    Memory(u64),
}

/// The bytes above the return address: `arguments` bytes of stack
/// arguments (and shadow space), then, when there are `extra` bytes of
/// struct copies and return buffer, padding to 16 and those bytes. Returns
/// the total and the offset of the extra area.
fn above(arguments: usize, extra: usize) -> (usize, usize) {
    if extra == 0 {
        (arguments, arguments)
    } else {
        let area = round_up(arguments, 16);
        (area + extra, area)
    }
}

/// What differs between a 32- and a 64-bit Wine target.
trait Convention {
    /// `CS` while the thread executes PE code.
    const CS: u64;
    /// Why a call without a safe point was refused.
    const STOPPED_OUTSIDE: &'static str;
    /// Why a safe-point hit was refused.
    const SAFE_POINT_OUTSIDE: &'static str;
    /// Why a return hit was refused.
    const RETURN_OUTSIDE: &'static str;

    /// The placed arguments.
    type Arguments;

    /// Validates the request and places its arguments; `result_len` is the
    /// length of the struct result buffer.
    fn arguments(
        spec: &CallSpec<'_>,
        prototype: &Prototype<'_>,
        result_len: usize,
    ) -> Result<Self::Arguments, SysError>;

    /// Refuses a safe point outside PE code before anything is armed.
    fn check_safe_point(
        process: &Process,
        regions: &RegionMap,
        safe_point: u64,
    ) -> Result<(), SysError>;

    /// Returns `true` when an initial stop is in PE code.
    fn stopped_in_pe(
        process: &Process,
        regions: &RegionMap,
        registers: &libc::user_regs_struct,
    ) -> bool;

    /// Computes the call frame below `saved_sp`.
    fn frame(saved_sp: u64, arguments: &Self::Arguments) -> Option<Frame>;

    /// Points the hidden return pointer and the struct copies into `frame`.
    fn bind(arguments: &mut Self::Arguments, frame: &Frame);

    /// Bytes written at the frame, as many as [`Convention::frame`] reserves:
    /// return address, the stack part, then any struct copies and a zeroed
    /// return buffer.
    fn payload(return_address: u64, arguments: &Self::Arguments) -> Vec<u8>;

    /// Returns where a declared struct return comes back.
    fn struct_result(arguments: &Self::Arguments, frame: &Frame) -> Option<StructReturn>;

    /// Loads the register arguments.
    fn load(registers: &mut libc::user_regs_struct, arguments: &Self::Arguments);

    /// Returns the floating-point state the call starts with when it differs
    /// from `saved`, the state the run restores afterwards.
    fn call_fp(saved: &FpState, arguments: &Self::Arguments) -> Result<Option<FpState>, SysError>;

    /// Returns the declared floating-point return type.
    fn float_result(arguments: &Self::Arguments) -> Option<Float>;

    /// Reads a floating-point result from the state at the return.
    fn read_float(state: &FpState, float: Float) -> Result<u64, SysError>;

    /// Reads the integer result.
    fn result(registers: &libc::user_regs_struct) -> u64;
}

/// A 32-bit PE: every `x86` convention, 64-bit stack arguments.
enum I386 {}

/// Arguments for a 32-bit call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct I386Arguments {
    layout: X86Layout,
    result: Option<Float>,
    /// The size of a declared struct return.
    struct_size: Option<usize>,
}

impl I386Arguments {
    /// The total bytes above the return address and the offset of the
    /// return buffer among them.
    fn above(&self) -> (usize, usize) {
        let buffer = match self.struct_size {
            Some(size) if self.layout.hidden => round_up(size, 16),
            _ => 0,
        };
        above(4 * self.layout.stack().len(), buffer)
    }
}

impl Convention for I386 {
    const CS: u64 = CS_I386;
    const STOPPED_OUTSIDE: &'static str =
        "the target is stopped in 64-bit Wine code; provide a safe point in 32-bit code";
    const SAFE_POINT_OUTSIDE: &'static str = "the safe point was hit outside 32-bit mode";
    const RETURN_OUTSIDE: &'static str = "the return breakpoint was hit outside 32-bit mode";

    type Arguments = I386Arguments;

    fn arguments(
        spec: &CallSpec<'_>,
        prototype: &Prototype<'_>,
        result_len: usize,
    ) -> Result<I386Arguments, SysError> {
        let classes = Classes::resolve_prototype(spec.args.len(), &spec.signature, prototype)?;
        classes.check_struct_slots(spec.args)?;
        classes.check_result_buffer(spec.args.len(), result_len)?;
        let structs = struct_bytes(prototype.struct_arguments());
        let layout = x86_args::build(X86Abi::from(spec.abi), spec.args, &classes, &structs)?;
        if spec.function > u64::from(u32::MAX) {
            return Err(SysError::InvalidAddress {
                address: spec.function,
                reason: "the function address does not fit in a 32-bit target",
            });
        }
        if let Some(safe_point) = spec.safe_point
            && safe_point > u64::from(u32::MAX)
        {
            return Err(SysError::InvalidAddress {
                address: safe_point,
                reason: "the safe point does not fit in a 32-bit target",
            });
        }
        Ok(I386Arguments {
            layout,
            result: classes.result(),
            struct_size: classes.struct_result().map(|shape| shape.size),
        })
    }

    fn check_safe_point(_: &Process, _: &RegionMap, _: u64) -> Result<(), SysError> {
        // The code segment at the hit tells 32-bit PE code apart.
        Ok(())
    }

    fn stopped_in_pe(_: &Process, _: &RegionMap, registers: &libc::user_regs_struct) -> bool {
        registers.cs == CS_I386
    }

    fn frame(saved_sp: u64, arguments: &I386Arguments) -> Option<Frame> {
        let (total, area) = arguments.above();
        let layout = frame_x86::layout_above(saved_sp, u64::try_from(total).ok()?)?;
        Some(Frame {
            frame: layout.frame,
            end: layout.end,
            area: layout.frame.checked_add(4)?.checked_add(area as u64)?,
        })
    }

    fn bind(arguments: &mut I386Arguments, frame: &Frame) {
        // A 32-bit frame lies below 4 GiB: its stack pointer is 32-bit.
        arguments.layout.set_hidden(frame.area as u32);
    }

    fn payload(return_address: u64, arguments: &I386Arguments) -> Vec<u8> {
        let stack = arguments.layout.stack();
        let (total, _) = arguments.above();
        let mut payload = Vec::with_capacity(4 + total);
        payload.extend_from_slice(&(return_address as u32).to_le_bytes());
        for argument in stack {
            payload.extend_from_slice(&argument.to_le_bytes());
        }
        payload.resize(4 + total, 0);
        payload
    }

    fn struct_result(arguments: &I386Arguments, frame: &Frame) -> Option<StructReturn> {
        arguments.struct_size?;
        Some(if arguments.layout.hidden {
            StructReturn::Memory(frame.area)
        } else {
            StructReturn::Registers
        })
    }

    fn load(registers: &mut libc::user_regs_struct, arguments: &I386Arguments) {
        registers.rax = 0;
        registers.rcx = arguments.layout.ecx.map_or(0, u64::from);
        registers.rdx = arguments.layout.edx.map_or(0, u64::from);
    }

    fn call_fp(saved: &FpState, _: &I386Arguments) -> Result<Option<FpState>, SysError> {
        // The convention requires an empty x87 stack at every call. A safe
        // point in the middle of an x87 expression leaves values on it,
        // which an x87-heavy callee would overflow; and a floating-point
        // result must be the one value the function pushes, so a stale
        // value is never read back as the result. The run writes the saved
        // stack back afterwards.
        let mut state = saved.duplicate()?;
        state.empty_x87_stack();
        Ok(Some(state))
    }

    fn float_result(arguments: &I386Arguments) -> Option<Float> {
        arguments.result
    }

    fn read_float(state: &FpState, float: Float) -> Result<u64, SysError> {
        // `fstp` to memory would round the 80-bit value the same way.
        state
            .st0()
            .map(|value| x87::to_bits(&value, float))
            .ok_or(SysError::CallFailed(CallStatus::NoFloatResult))
    }

    fn result(registers: &libc::user_regs_struct) -> u64 {
        (u64::from(registers.rdx as u32) << 32) | u64::from(registers.rax as u32)
    }
}

/// A 64-bit PE: the Microsoft x64 convention.
enum Amd64 {}

/// Arguments for a Microsoft x64 call.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Amd64Arguments {
    placed: Win64,
    /// The struct copies, as they are written to the copy area.
    copies: Vec<u8>,
    result: Option<Float>,
    /// The size of a declared struct return.
    struct_size: Option<usize>,
}

impl Amd64Arguments {
    /// The bytes of the return buffer in the frame.
    fn buffer_len(&self) -> usize {
        match self.struct_size {
            Some(size) if self.placed.hidden => round_up(size, 16),
            _ => 0,
        }
    }

    /// The total bytes above the return address and the offset of the
    /// struct area (copies, then the return buffer) among them.
    fn above(&self) -> (usize, usize) {
        let stack = self
            .placed
            .positions()
            .len()
            .saturating_sub(frame_win64::REGISTER_ARGUMENTS);
        above(
            frame_win64::SHADOW_SPACE as usize + 8 * stack,
            self.copies.len() + self.buffer_len(),
        )
    }
}

impl Convention for Amd64 {
    const CS: u64 = CS_AMD64;
    const STOPPED_OUTSIDE: &'static str = "the target is stopped outside 64-bit PE code (in Wine's Unix side or a non-PE mapping); provide a safe point in PE code";
    const SAFE_POINT_OUTSIDE: &'static str = "the safe point was hit outside 64-bit mode";
    const RETURN_OUTSIDE: &'static str = "the return breakpoint was hit outside 64-bit mode";

    type Arguments = Amd64Arguments;

    fn arguments(
        spec: &CallSpec<'_>,
        prototype: &Prototype<'_>,
        result_len: usize,
    ) -> Result<Amd64Arguments, SysError> {
        if spec.args.len() > MAX_ARGUMENTS {
            return Err(SysError::InvalidArgument {
                index: MAX_ARGUMENTS,
                reason: "at most six arguments are supported",
            });
        }
        if spec.abi != Abi::Auto {
            return Err(SysError::Unsupported {
                operation: "remote call",
                reason: "a 64-bit Wine target uses the Microsoft x64 convention (Auto) only",
            });
        }
        if !spec.signature.wide_arguments.is_empty() {
            return Err(SysError::Unsupported {
                operation: "remote call",
                reason: "64-bit argument declarations only apply to 32-bit targets",
            });
        }
        let classes = Classes::resolve_prototype(spec.args.len(), &spec.signature, prototype)?;
        classes.check_f32(spec.args)?;
        classes.check_struct_slots(spec.args)?;
        classes.check_result_buffer(spec.args.len(), result_len)?;
        let structs = struct_bytes(prototype.struct_arguments());
        let placed = Win64::place(spec.args, &classes, &structs);
        let mut copies = vec![0u8; placed.copy_len()];
        placed.write_copies(&structs, &mut copies);
        Ok(Amd64Arguments {
            placed,
            copies,
            result: classes.result(),
            struct_size: classes.struct_result().map(|shape| shape.size),
        })
    }

    fn check_safe_point(
        process: &Process,
        regions: &RegionMap,
        safe_point: u64,
    ) -> Result<(), SysError> {
        if in_pe64_image(process, regions, safe_point) {
            Ok(())
        } else {
            Err(SysError::InvalidAddress {
                address: safe_point,
                reason: "the safe point is not in the code of a 64-bit PE image",
            })
        }
    }

    fn stopped_in_pe(
        process: &Process,
        regions: &RegionMap,
        registers: &libc::user_regs_struct,
    ) -> bool {
        registers.cs == CS_AMD64 && in_pe64_image(process, regions, registers.rip)
    }

    fn frame(saved_sp: u64, arguments: &Amd64Arguments) -> Option<Frame> {
        let (total, area) = arguments.above();
        let layout = frame_win64::layout_above(saved_sp, u64::try_from(total).ok()?)?;
        Some(Frame {
            frame: layout.frame,
            end: layout.end,
            area: layout.frame.checked_add(8)?.checked_add(area as u64)?,
        })
    }

    fn bind(arguments: &mut Amd64Arguments, frame: &Frame) {
        let copies = frame.area;
        let buffer = copies.wrapping_add(arguments.copies.len() as u64);
        arguments.placed.bind(copies, buffer);
    }

    fn payload(return_address: u64, arguments: &Amd64Arguments) -> Vec<u8> {
        let stack = arguments
            .placed
            .positions()
            .get(frame_win64::REGISTER_ARGUMENTS..)
            .unwrap_or(&[]);
        let (total, area) = arguments.above();
        let mut payload = Vec::with_capacity(8 + total);
        payload.extend_from_slice(&return_address.to_le_bytes());
        // The shadow space belongs to the callee; it starts zeroed.
        payload.extend_from_slice(&[0u8; frame_win64::SHADOW_SPACE as usize]);
        for argument in stack {
            payload.extend_from_slice(&argument.to_le_bytes());
        }
        if !arguments.copies.is_empty() {
            payload.resize(8 + area, 0);
            payload.extend_from_slice(&arguments.copies);
        }
        payload.resize(8 + total, 0);
        payload
    }

    fn struct_result(arguments: &Amd64Arguments, frame: &Frame) -> Option<StructReturn> {
        arguments.struct_size?;
        Some(if arguments.placed.hidden {
            StructReturn::Memory(frame.area.wrapping_add(arguments.copies.len() as u64))
        } else {
            StructReturn::Registers
        })
    }

    fn load(registers: &mut libc::user_regs_struct, arguments: &Amd64Arguments) {
        let mut positions = [0u64; frame_win64::REGISTER_ARGUMENTS];
        for (slot, value) in positions.iter_mut().zip(arguments.placed.positions()) {
            *slot = *value;
        }
        let [first, second, third, fourth] = positions;
        registers.rax = 0;
        registers.rcx = first;
        registers.rdx = second;
        registers.r8 = third;
        registers.r9 = fourth;
    }

    fn call_fp(saved: &FpState, arguments: &Amd64Arguments) -> Result<Option<FpState>, SysError> {
        // The convention reads argument `i` (`i` < 4) from `XMM<i>` when it
        // is floating-point and from the general register otherwise, so the
        // first four values go to both; the stack slots hold the bits as
        // they are.
        if !arguments.placed.vectors {
            return Ok(None);
        }
        let mut state = saved.duplicate()?;
        for (index, value) in arguments
            .placed
            .positions()
            .iter()
            .take(frame_win64::REGISTER_ARGUMENTS)
            .enumerate()
        {
            state.set_xmm_low(index, *value);
        }
        Ok(Some(state))
    }

    fn float_result(arguments: &Amd64Arguments) -> Option<Float> {
        arguments.result
    }

    fn read_float(state: &FpState, float: Float) -> Result<u64, SysError> {
        let value = state.xmm_low(0);
        Ok(match float {
            Float::F32 => value & u64::from(u32::MAX),
            Float::F64 => value,
        })
    }

    fn result(registers: &libc::user_regs_struct) -> u64 {
        registers.rax
    }
}

/// Detaches and reports `error` before any target state was modified.
fn fail_detached(tid: libc::pid_t, error: SysError) -> CallOutcome {
    CallOutcome {
        result: Err(error),
        cleanup: linux::detach(tid).err(),
    }
}

/// Runs a call on a stopped Wine thread and always attempts restore/detach.
fn run<C: Convention>(
    attached: &mut Attached,
    process: &Process,
    spec: &CallSpec<'_>,
    prototype: &Prototype<'_>,
    result: &mut [u8],
) -> CallOutcome {
    let tid = attached.tid;
    let CallSpec {
        function,
        args,
        safe_point,
        timeout,
        ..
    } = *spec;
    if args.len() > MAX_ARGUMENTS {
        return fail_detached(
            tid,
            SysError::InvalidArgument {
                index: MAX_ARGUMENTS,
                reason: "at most six arguments are supported",
            },
        );
    }
    let mut arguments = match C::arguments(spec, prototype, result.len()) {
        Ok(arguments) => arguments,
        Err(error) => return fail_detached(tid, error),
    };
    if safe_point == Some(function) {
        return fail_detached(
            tid,
            SysError::InvalidArgument {
                index: 0,
                reason: "the safe point must differ from the function address",
            },
        );
    }

    let initial = match linux::get_registers(tid) {
        Ok(registers) => registers,
        Err(error) => return fail_detached(tid, error),
    };
    let debug = match linux::read_debug_state(tid) {
        Ok(state) => state,
        Err(error) => return fail_detached(tid, error),
    };
    attached.debug = Some(debug);
    // One region snapshot serves the function, the safe point, and the frame.
    let regions = match process.region_map() {
        Ok(regions) => regions,
        Err(source) => {
            return fail_detached(tid, crate::inspect("Process::region_map")(source));
        }
    };
    if let Err(error) = linux::ensure_executable(
        &regions,
        function,
        "the function address is not in an executable region",
    ) {
        return fail_detached(tid, error);
    }
    if let Some(safe_point) = safe_point {
        if let Err(error) = linux::ensure_executable(
            &regions,
            safe_point,
            "the safe point is not in an executable region",
        ) {
            return fail_detached(tid, error);
        }
        if let Err(error) = C::check_safe_point(process, &regions, safe_point) {
            return fail_detached(tid, error);
        }
    }

    // Choose the stop to make the call from. The state saved for the final
    // restore is the state at that stop, not the initial attach state: the
    // thread legitimately executes until it reaches the safe point.
    let (base, fp) = match safe_point {
        Some(safe_point) if initial.cs == C::CS && initial.rip == safe_point => {
            match linux::get_fp_state(tid) {
                Ok(fp) => (initial, fp),
                Err(error) => return fail_detached(tid, error),
            }
        }
        Some(safe_point) => {
            let slot = match debug::free_slot(debug.dr7) {
                Some(slot) => slot,
                None => {
                    return fail_detached(
                        tid,
                        SysError::Unsupported {
                            operation: "remote call",
                            reason: "the target uses all four hardware debug registers",
                        },
                    );
                }
            };
            if let Err(error) = arm(tid, slot, safe_point, debug.dr7) {
                return fail_armed(tid, &debug, error);
            }
            if let Err(error) = linux::resume(tid, 0) {
                return fail_armed(tid, &debug, error);
            }
            match wait_for_safe_point(tid, safe_point, slot, timeout, C::CS, C::SAFE_POINT_OUTSIDE)
            {
                Ok(SafePoint::Hit(registers)) => match linux::get_fp_state(tid) {
                    Ok(fp) => (*registers, fp),
                    Err(error) => return fail_armed(tid, &debug, error),
                },
                Ok(SafePoint::TimedOut) => {
                    // `wait_for_safe_point` interrupts and stops the tracee
                    // before returning `TimedOut`.
                    let registers = match linux::get_registers(tid) {
                        Ok(registers) => registers,
                        Err(error) => return fail_after_wait(tid, &debug, error),
                    };
                    let fp = match linux::get_fp_state(tid) {
                        Ok(fp) => fp,
                        Err(error) => return fail_armed(tid, &debug, error),
                    };
                    return fail_state(
                        tid,
                        &registers,
                        &fp,
                        &debug,
                        SysError::SafePointTimeout {
                            address: safe_point,
                            timeout,
                        },
                    );
                }
                Err(error) => return fail_after_wait(tid, &debug, error),
            }
        }
        None => {
            if !C::stopped_in_pe(process, &regions, &initial) {
                return CallOutcome {
                    result: Err(SysError::Unsupported {
                        operation: "remote call",
                        reason: C::STOPPED_OUTSIDE,
                    }),
                    cleanup: linux::detach(tid).err(),
                };
            }
            match linux::get_fp_state(tid) {
                Ok(fp) => (initial, fp),
                Err(error) => return fail_detached(tid, error),
            }
        }
    };

    if base.rip == function {
        return fail_state(
            tid,
            &base,
            &fp,
            &debug,
            SysError::InvalidArgument {
                index: 0,
                reason: "the function address equals the return address",
            },
        );
    }

    let slot = match debug::free_slot(debug.dr7) {
        Some(slot) => slot,
        None => {
            return fail_state(
                tid,
                &base,
                &fp,
                &debug,
                SysError::Unsupported {
                    operation: "remote call",
                    reason: "the target uses all four hardware debug registers",
                },
            );
        }
    };
    // Arm the return breakpoint at the safe point / interrupted instruction.
    if let Err(error) = arm(tid, slot, base.rip, debug.dr7) {
        return fail_state(tid, &base, &fp, &debug, error);
    }

    let frame = match C::frame(base.rsp, &arguments) {
        Some(frame) => frame,
        None => {
            return fail_state(
                tid,
                &base,
                &fp,
                &debug,
                SysError::InvalidAddress {
                    address: base.rsp,
                    reason: "the stack pointer is too low for a call frame",
                },
            );
        }
    };
    // The safe-point wait can last seconds, so the frame check takes a fresh
    // snapshot instead of reusing the pre-wait one.
    let frame_regions = match process.region_map() {
        Ok(regions) => regions,
        Err(source) => {
            return fail_state(
                tid,
                &base,
                &fp,
                &debug,
                crate::inspect("Process::region_map")(source),
            );
        }
    };
    if let Err(error) = linux::ensure_frame(&frame_regions, frame.frame, frame.end, base.rsp) {
        return fail_state(tid, &base, &fp, &debug, error);
    }

    // The return address followed by the convention's stack part and any
    // struct copies and return buffer, in one transfer.
    C::bind(&mut arguments, &frame);
    let payload = C::payload(base.rip, &arguments);
    if let Err(source) = process.write(Address::new(frame.frame), &payload) {
        return fail_state(
            tid,
            &base,
            &fp,
            &debug,
            SysError::Inspect {
                operation: "Process::write",
                source: Box::new(source),
            },
        );
    }

    let mut registers = base;
    registers.rip = function;
    registers.rsp = frame.frame;
    registers.orig_rax = u64::MAX;
    // The ABI requires the direction flag to be clear at function entry, and
    // the trap flag must not single-step the callee.
    registers.eflags &= !(EFLAGS_DF | EFLAGS_TF);
    C::load(&mut registers, &arguments);
    // The restore below and every failure path write `fp` back, so the
    // call's own floating-point state never outlives the call.
    match C::call_fp(&fp, &arguments) {
        Ok(Some(state)) => {
            if let Err(error) = linux::set_fp_state(tid, &state) {
                return fail_state(tid, &base, &fp, &debug, error);
            }
        }
        Ok(None) => {}
        Err(error) => return fail_state(tid, &base, &fp, &debug, error),
    }
    if let Err(error) = linux::set_registers(tid, &registers) {
        return fail_state(tid, &base, &fp, &debug, error);
    }

    if let Err(error) = linux::resume(tid, 0) {
        return fail_state(tid, &base, &fp, &debug, error);
    }
    if let Err(error) = linux::wait_for_breakpoint(tid, base.rip, slot, frame.frame) {
        return fail_state(tid, &base, &fp, &debug, error);
    }
    let hit = match linux::get_registers(tid) {
        Ok(registers) => registers,
        Err(error) => return fail_state(tid, &base, &fp, &debug, error),
    };
    if hit.cs != C::CS {
        return fail_state(
            tid,
            &base,
            &fp,
            &debug,
            SysError::Unsupported {
                operation: "remote call",
                reason: C::RETURN_OUTSIDE,
            },
        );
    }

    let value = match (
        C::struct_result(&arguments, &frame),
        C::float_result(&arguments),
    ) {
        (Some(StructReturn::Registers), _) => {
            store_low(result, C::result(&hit));
            0
        }
        (Some(StructReturn::Memory(buffer)), _) => {
            match process.read(Address::new(buffer), result) {
                Ok(()) => 0,
                Err(source) => {
                    return fail_state(
                        tid,
                        &base,
                        &fp,
                        &debug,
                        crate::inspect("Process::read")(source),
                    );
                }
            }
        }
        (None, None) => C::result(&hit),
        (None, Some(float)) => {
            match linux::get_fp_state(tid).and_then(|state| C::read_float(&state, float)) {
                Ok(value) => value,
                Err(error) => return fail_state(tid, &base, &fp, &debug, error),
            }
        }
    };
    let cleanup = linux::restore_and_detach(tid, &base, Some(&fp), &debug, 0).err();
    CallOutcome {
        result: Ok(value),
        cleanup,
    }
}

/// The outcome of waiting for a safe point.
enum SafePoint {
    Hit(Box<libc::user_regs_struct>),
    TimedOut,
}

/// Waits until the hardware breakpoint at `safe_point` fires in mode `cs`.
///
/// On timeout the tracee is interrupted and stopped so the caller can restore
/// and detach it.
fn wait_for_safe_point(
    tid: libc::pid_t,
    safe_point: u64,
    slot: u8,
    timeout: Duration,
    cs: u64,
    outside: &'static str,
) -> Result<SafePoint, SysError> {
    const MAX_SAFE_POINT_STOPS: usize = 1024;
    let deadline = Instant::now().checked_add(timeout);
    let mut stops = 0usize;
    loop {
        // The deadline must be checked on every iteration: a tracee that keeps
        // stopping (for example a job-control group-stop that is resumed each
        // time) never lets `poll` return 0, so checking only there would let
        // the documented timeout expire silently.
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            interrupt_and_stop(tid)?;
            return Ok(SafePoint::TimedOut);
        }
        match poll(tid, deadline)? {
            Poll::Exited => return Err(SysError::CallFailed(CallStatus::Exited)),
            Poll::TimedOut => {
                interrupt_and_stop(tid)?;
                return Ok(SafePoint::TimedOut);
            }
            Poll::Stopped(status) => {
                let signal = libc::WSTOPSIG(status);
                if signal == libc::SIGTRAP && linux::is_breakpoint_hit(tid, safe_point, slot) {
                    let registers = linux::get_registers(tid)?;
                    if registers.cs == cs {
                        return Ok(SafePoint::Hit(Box::new(registers)));
                    }
                    return Err(SysError::Unsupported {
                        operation: "remote call",
                        reason: outside,
                    });
                }
                if linux::is_event_stop(status) {
                    // A group-stop or another event stop; the thread will not
                    // reach the safe point until something external resumes it.
                    return Err(SysError::CallFailed(CallStatus::Signal(signal)));
                }
                stops = stops.saturating_add(1);
                if stops > MAX_SAFE_POINT_STOPS {
                    return Err(SysError::CallFailed(CallStatus::Signal(signal)));
                }
                linux::resume(tid, signal)?;
            }
        }
    }
}

/// One non-blocking wait result.
enum Poll {
    Stopped(libc::c_int),
    Exited,
    TimedOut,
}

/// Polls for a tracee stop without blocking past `deadline`.
fn poll(tid: libc::pid_t, deadline: Option<Instant>) -> Result<Poll, SysError> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` is a writable `c_int` and `tid` is the traced
        // thread owned by this process.
        let result = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(linux::platform("waitpid", &error));
        }
        if result == 0 {
            if let Some(deadline) = deadline
                && Instant::now() >= deadline
            {
                return Ok(Poll::TimedOut);
            }
            std::thread::sleep(POLL_INTERVAL);
            continue;
        }
        if libc::WIFSTOPPED(status) {
            return Ok(Poll::Stopped(status));
        }
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            return Ok(Poll::Exited);
        }
    }
}

/// Arms the hardware execution breakpoint in `slot` at `address`.
fn arm(tid: libc::pid_t, slot: u8, address: u64, saved_dr7: u64) -> Result<(), SysError> {
    // Clear the status bits left by an earlier hit before re-arming.
    linux::poke_user(tid, linux::DR6_OFFSET, 0, "PTRACE_POKEUSER(DR6)")?;
    linux::poke_user(
        tid,
        linux::debug_register_offset(slot),
        address,
        "PTRACE_POKEUSER(DR0-DR3)",
    )?;
    linux::poke_user(
        tid,
        linux::DR7_OFFSET,
        debug::enable_execute(saved_dr7, slot),
        "PTRACE_POKEUSER(DR7)",
    )?;
    Ok(())
}

/// Restores the debug registers after a failed arming step and detaches.
///
/// The general-purpose and floating-point state were not modified yet.
fn fail_armed(tid: libc::pid_t, debug: &DebugState, error: SysError) -> CallOutcome {
    let mut failures = Failures::default();
    failures.record(linux::restore_debug_state(tid, debug));
    failures.record(linux::detach(tid));
    CallOutcome {
        result: Err(error),
        cleanup: failures.into_option(),
    }
}

/// Restores and detaches after a safe-point wait error.
///
/// The tracee may be stopped or still running; both cases are handled so the
/// armed debug registers are not left behind.
fn fail_after_wait(tid: libc::pid_t, debug: &DebugState, error: SysError) -> CallOutcome {
    // If the tracee is already stopped, restore and detach without sending
    // PTRACE_INTERRUPT: on a stopped tracee the interrupt trap is only
    // reported after a resume, so blocking on it would hang.
    if let Ok(registers) = linux::get_registers(tid) {
        return fail_state_without_fp(tid, &registers, debug, error);
    }
    if interrupt_and_stop(tid).is_ok()
        && let Ok(registers) = linux::get_registers(tid)
    {
        return fail_state_without_fp(tid, &registers, debug, error);
    }
    let _ = linux::restore_debug_state(tid, debug);
    CallOutcome {
        result: Err(error),
        cleanup: linux::detach(tid).err(),
    }
}

/// Interrupts a running tracee and waits for the stop, bounded by a grace
/// period so an uninterruptible target cannot hang cleanup forever.
fn interrupt_and_stop(tid: libc::pid_t) -> Result<(), SysError> {
    const STOP_GRACE: Duration = Duration::from_millis(500);

    let mut status: libc::c_int = 0;
    // SAFETY: `status` is writable and `tid` is the traced thread.
    let reaped = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
    if reaped == tid {
        return stop_outcome(status);
    }
    if reaped < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(linux::platform("waitpid", &error));
        }
    }

    let _ = linux::ptrace_raw(libc::PTRACE_INTERRUPT, tid, 0, 0, "PTRACE_INTERRUPT");
    let deadline = Instant::now().checked_add(STOP_GRACE);
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` is writable and `tid` is the traced thread.
        let reaped = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
        if reaped == tid {
            return stop_outcome(status);
        }
        if reaped < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(linux::platform("waitpid", &error));
            }
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(SysError::Unsupported {
                operation: "remote call",
                reason: "the target did not stop for cleanup",
            });
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Converts a reaped stop into the cleanup expectation.
fn stop_outcome(status: libc::c_int) -> Result<(), SysError> {
    if libc::WIFSTOPPED(status) {
        Ok(())
    } else {
        Err(SysError::TargetExited)
    }
}

/// Restores the selected stop state and detaches, keeping the failure.
fn fail_state(
    tid: libc::pid_t,
    base: &libc::user_regs_struct,
    fp: &FpState,
    debug: &DebugState,
    error: SysError,
) -> CallOutcome {
    let cleanup = linux::restore_and_detach(tid, base, Some(fp), debug, 0).err();
    CallOutcome {
        result: Err(error),
        cleanup,
    }
}

/// Stops with a stopped tracee whose floating-point state could not be read.
///
/// The thread already ran, so its current FP state is its own; there is
/// nothing of ours to restore for it.
fn fail_state_without_fp(
    tid: libc::pid_t,
    base: &libc::user_regs_struct,
    debug: &DebugState,
    error: SysError,
) -> CallOutcome {
    let cleanup = linux::restore_and_detach(tid, base, None, debug, 0).err();
    CallOutcome {
        result: Err(error),
        cleanup,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(args: &[u64]) -> CallSpec<'_> {
        CallSpec {
            function: 0x1_4000_1000,
            args,
            abi: Abi::Auto,
            signature: Signature::default(),
            safe_point: None,
            timeout: Duration::from_secs(1),
        }
    }

    /// Places a request without structs.
    fn plain<C: Convention>(spec: &CallSpec<'_>) -> Result<C::Arguments, SysError> {
        C::arguments(spec, &Prototype::new(), 0)
    }

    fn zeroed_registers() -> libc::user_regs_struct {
        // SAFETY: `user_regs_struct` is plain integer data; all-zero is valid.
        unsafe { std::mem::zeroed() }
    }

    fn header(machine: u16, magic: u16, size_of_image: u32) -> ([u8; 0x40], [u8; NT_BYTES]) {
        let mut dos = [0u8; 0x40];
        dos[0..2].copy_from_slice(b"MZ");
        dos[0x3c] = 0x80;
        let mut nt = [0u8; NT_BYTES];
        nt[0..4].copy_from_slice(b"PE\0\0");
        nt[4..6].copy_from_slice(&machine.to_le_bytes());
        nt[24..26].copy_from_slice(&magic.to_le_bytes());
        nt[80..84].copy_from_slice(&size_of_image.to_le_bytes());
        (dos, nt)
    }

    #[test]
    fn pe_headers_name_their_bitness_only_when_machine_and_magic_agree() {
        let (dos, nt) = header(MACHINE_AMD64, MAGIC_PE32_PLUS, 0x2000);
        let parsed = PeHeader::parse(&dos, &nt).expect("parse");
        assert_eq!(parsed.bitness(), Some(WineBitness::Bits64));
        assert_eq!(parsed.size_of_image, 0x2000);
        let (dos, nt) = header(MACHINE_I386, MAGIC_PE32, 0x1000);
        assert_eq!(
            PeHeader::parse(&dos, &nt).and_then(PeHeader::bitness),
            Some(WineBitness::Bits32)
        );
        let (dos, nt) = header(MACHINE_I386, MAGIC_PE32_PLUS, 0x1000);
        assert_eq!(PeHeader::parse(&dos, &nt).and_then(PeHeader::bitness), None);
        let (mut dos, nt) = header(MACHINE_AMD64, MAGIC_PE32_PLUS, 0x1000);
        dos[0] = b'Z';
        assert_eq!(PeHeader::parse(&dos, &nt), None);
    }

    #[test]
    fn the_nearest_pe_header_below_decides_the_image() {
        let image = PeHeader {
            machine: MACHINE_AMD64,
            magic: MAGIC_PE32_PLUS,
            size_of_image: 0x10_0000,
        };
        let image32 = PeHeader {
            machine: MACHINE_I386,
            magic: MAGIC_PE32,
            size_of_image: 0x10_0000,
        };
        // Header page at 0x1_4000_0000; a later file-backed data page that is
        // not a header; anonymous `.text` between them is not a candidate.
        let headers = |base: u64, _: u64| match base {
            0x1_4000_0000 => Some(image),
            0x2_0000_0000 => Some(image32),
            _ => None,
        };
        let pe64 = [(0x1_4008_0000, 0x1000), (0x1_4000_0000, 0x1000)];
        assert!(image64_contains(pe64, 0x1_4000_1234, headers));
        assert!(image64_contains(pe64, 0x1_400F_FFFF, headers));
        assert!(!image64_contains(pe64, 0x1_4010_0000, headers));
        // A Unix library above the image: its ELF header is no PE header, and
        // the image below does not span that far.
        let unix = [(0x1_5000_0000, 0x1000), (0x1_4000_0000, 0x1000)];
        assert!(!image64_contains(unix, 0x1_5000_0010, headers));
        // The nearest header is a 32-bit image.
        assert!(!image64_contains(
            [(0x2_0000_0000, 0x1000)],
            0x2_0000_1000,
            headers
        ));
        // Nothing within the widest image span below.
        assert!(!image64_contains(
            [(0x1_4000_0000, 0x1000)],
            0x1_4000_0000 + (1 << 33),
            headers
        ));
        assert!(!image64_contains([], 0x1_4000_1000, headers));
    }

    #[test]
    fn amd64_places_four_registers_then_the_stack_above_the_shadow_space() {
        let arguments = plain::<Amd64>(&spec(&[1, 2, 3, 4, 5, 6])).expect("arguments");
        let mut registers = zeroed_registers();
        registers.rax = 99;
        Amd64::load(&mut registers, &arguments);
        assert_eq!(
            (
                registers.rcx,
                registers.rdx,
                registers.r8,
                registers.r9,
                registers.rax
            ),
            (1, 2, 3, 4, 0)
        );
        let payload = Amd64::payload(0x1_4000_2000, &arguments);
        assert_eq!(payload.len(), 8 + 32 + 16);
        assert_eq!(&payload[0..8], &0x1_4000_2000u64.to_le_bytes());
        assert!(payload[8..40].iter().all(|byte| *byte == 0));
        assert_eq!(&payload[40..48], &5u64.to_le_bytes());
        assert_eq!(&payload[48..56], &6u64.to_le_bytes());
    }

    #[test]
    fn amd64_register_only_calls_write_the_shadow_space_and_nothing_more() {
        let arguments = plain::<Amd64>(&spec(&[u64::MAX, 7])).expect("arguments");
        let mut registers = zeroed_registers();
        registers.r8 = 5;
        registers.r9 = 5;
        Amd64::load(&mut registers, &arguments);
        assert_eq!((registers.rcx, registers.rdx), (u64::MAX, 7));
        assert_eq!((registers.r8, registers.r9), (0, 0));
        assert_eq!(Amd64::payload(0x10, &arguments).len(), 8 + 32);
        let frame = Amd64::frame(0x0014_fe40, &arguments).expect("frame");
        assert_eq!(frame.end - frame.frame, 8 + 32);
    }

    #[test]
    fn amd64_refuses_other_conventions_and_wide_declarations() {
        let mut request = spec(&[1]);
        request.abi = Abi::Thiscall;
        assert!(matches!(
            plain::<Amd64>(&request),
            Err(SysError::Unsupported { .. })
        ));
        let mut request = spec(&[1]);
        request.signature.wide_arguments = &[0];
        assert!(matches!(
            plain::<Amd64>(&request),
            Err(SysError::Unsupported { .. })
        ));
        assert!(matches!(
            plain::<Amd64>(&spec(&[0; MAX_ARGUMENTS + 1])),
            Err(SysError::InvalidArgument {
                index: MAX_ARGUMENTS,
                ..
            })
        ));
    }

    #[test]
    fn amd64_returns_the_full_rax() {
        let mut registers = zeroed_registers();
        registers.rax = 0x1122_3344_5566_7788;
        registers.rdx = 0xFFFF;
        assert_eq!(Amd64::result(&registers), 0x1122_3344_5566_7788);
    }

    #[test]
    fn i386_keeps_edx_eax_and_the_32_bit_limits() {
        let mut registers = zeroed_registers();
        registers.rax = 0xAAAA_BBBB_0000_0001;
        registers.rdx = 0xCCCC_DDDD_0000_0002;
        assert_eq!(I386::result(&registers), 0x0000_0002_0000_0001);
        let mut request = spec(&[1]);
        request.function = 0x1_0000_0000;
        assert!(matches!(
            plain::<I386>(&request),
            Err(SysError::InvalidAddress { .. })
        ));
        let mut request = spec(&[1]);
        request.function = 0x40_1000;
        request.safe_point = Some(0x1_0000_0000);
        assert!(matches!(
            plain::<I386>(&request),
            Err(SysError::InvalidAddress { .. })
        ));
        request.safe_point = Some(0x40_2000);
        request.abi = Abi::Thiscall;
        let layout = plain::<I386>(&request).expect("layout");
        let mut registers = zeroed_registers();
        I386::load(&mut registers, &layout);
        assert_eq!(registers.rcx, 1);
        assert_eq!(
            I386::payload(0x40_2000, &layout),
            0x40_2000u32.to_le_bytes()
        );
    }

    #[test]
    fn amd64_loads_vector_registers_only_for_floating_point_calls() {
        let saved = FpState::zeroed_legacy();
        let integers = plain::<Amd64>(&spec(&[1, 2])).expect("arguments");
        assert!(Amd64::call_fp(&saved, &integers).expect("state").is_none());
        assert_eq!(Amd64::float_result(&integers), None);

        let half = 0.5f64.to_bits();
        let values = [half, 2, 3, 4, 5];
        let mut request = spec(&values);
        request.signature.float_arguments = &[(0, Float::F64), (4, Float::F64)];
        request.signature.float_return = Some(Float::F32);
        let arguments = plain::<Amd64>(&request).expect("arguments");
        let state = Amd64::call_fp(&saved, &arguments)
            .expect("state")
            .expect("vectors");
        assert_eq!(
            [0, 1, 2, 3, 4].map(|index| state.xmm_low(index)),
            [half, 2, 3, 4, 0]
        );
        // The saved state is untouched; the run restores it afterwards.
        assert_eq!(saved.xmm_low(0), 0);
        // Argument 4 is a stack slot holding the bits as they are.
        assert_eq!(&Amd64::payload(0, &arguments)[40..48], &5u64.to_le_bytes());
        assert_eq!(Amd64::float_result(&arguments), Some(Float::F32));

        let mut after = FpState::zeroed_legacy();
        after.set_xmm_low(0, 0xDEAD_BEEF_3F80_0000);
        assert_eq!(
            Amd64::read_float(&after, Float::F32).ok(),
            Some(0x3F80_0000)
        );
        assert_eq!(
            Amd64::read_float(&after, Float::F64).ok(),
            Some(0xDEAD_BEEF_3F80_0000)
        );

        let mut request = spec(&[1 << 32]);
        request.signature.float_arguments = &[(0, Float::F32)];
        assert!(matches!(
            plain::<Amd64>(&request),
            Err(SysError::InvalidArgument { index: 0, .. })
        ));
    }

    #[test]
    fn i386_reads_a_floating_point_result_from_st0_of_an_emptied_stack() {
        let mut saved = FpState::zeroed_legacy();
        saved.push_st0_for_tests([7; 10]);
        let values = [u64::from(1.5f32.to_bits()), 2.0f64.to_bits()];
        let mut request = spec(&values);
        request.function = 0x40_1000;
        request.signature.float_arguments = &[(0, Float::F32), (1, Float::F64)];
        let integer_result = plain::<I386>(&request).expect("arguments");
        // Every 32-bit call starts on an empty x87 stack, whatever it returns.
        let start = I386::call_fp(&saved, &integer_result)
            .expect("state")
            .expect("emptied stack");
        assert_eq!(start.st0(), None);
        assert_eq!(integer_result.layout.stack().len(), 3);

        request.signature.float_return = Some(Float::F64);
        let arguments = plain::<I386>(&request).expect("arguments");
        let start = I386::call_fp(&saved, &arguments)
            .expect("state")
            .expect("emptied stack");
        assert_eq!(start.st0(), None);
        assert!(saved.st0().is_some(), "the saved state is untouched");
        assert!(matches!(
            I386::read_float(&start, Float::F64),
            Err(SysError::CallFailed(CallStatus::NoFloatResult))
        ));

        // 1.0 in the extended format: integer bit set, biased exponent 0x3FFF.
        let mut one = [0u8; 10];
        one[7] = 0x80;
        one[8] = 0xFF;
        one[9] = 0x3F;
        let mut after = FpState::zeroed_legacy();
        after.push_st0_for_tests(one);
        assert_eq!(
            I386::read_float(&after, Float::F64).ok(),
            Some(1.0f64.to_bits())
        );
        assert_eq!(
            I386::read_float(&after, Float::F32).ok(),
            Some(u64::from(1.0f32.to_bits()))
        );
    }
}
