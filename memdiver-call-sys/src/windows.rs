//! Windows backend: `CreateRemoteThread` plus a generated stub.
//!
//! The stub page is allocated read/write, written through `memdiver`, made
//! read/execute, and executed by a new remote thread. The result/completion
//! block lives in a **separate** writable allocation: `VirtualProtectEx` works
//! on whole pages, so a block next to the stub would become read-only with it.
//! The same data page holds the copies of struct arguments that the
//! Microsoft x64 convention passes by pointer and the buffer a struct is
//! returned through.

use std::io;
use std::mem::MaybeUninit;

use memdiver::{Address, Process};
use windows_sys::Win32::Foundation::{CloseHandle, FALSE, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_READWRITE, VirtualAllocEx,
    VirtualFreeEx, VirtualProtectEx,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, INFINITE, LPTHREAD_START_ROUTINE, OpenProcess,
    PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE, WaitForSingleObject,
};

use crate::error::{CallOutcome, CallStatus, OsFailure, SysError};
use crate::structs::{round_up, store_low};
use crate::stub::{self, GeneratedStub};
use crate::types::{Classes, Prototype, Signature, StructBytes, struct_bytes};
#[cfg(target_arch = "x86_64")]
use crate::win64_args::Win64;
#[cfg(target_arch = "x86")]
use crate::x86_args::{self, X86Abi};
use crate::{Abi, Failures, MAX_ARGUMENTS, inspect};

/// Bytes of the result and completion block at the start of the data page.
const RESULT_BLOCK: usize = 16;

/// An execution handle that pins the target process.
///
/// The handle requests `PROCESS_CREATE_THREAD`,
/// `PROCESS_QUERY_INFORMATION`, `PROCESS_VM_OPERATION`, `PROCESS_VM_READ`,
/// `PROCESS_VM_WRITE`, and `PROCESS_SYNCHRONIZE`. It is closed when the value
/// is dropped, or explicitly with [`Execution::close`].
#[derive(Debug)]
pub struct Execution {
    handle: Option<isize>,
}

impl Execution {
    /// Closes the process handle and reports a failure.
    ///
    /// # Errors
    ///
    /// Returns [`SysError::Platform`] when `CloseHandle` fails.
    pub fn close(mut self) -> Result<(), SysError> {
        match self.handle.take() {
            Some(handle) => close_handle(handle),
            None => Ok(()),
        }
    }

    /// Returns the raw handle, or zero after it was closed.
    fn raw(&self) -> isize {
        self.handle.unwrap_or(0)
    }
}

impl Drop for Execution {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = close_handle(handle);
        }
    }
}

/// Opens the execution handle for `pid`.
///
/// # Errors
///
/// Returns [`SysError::Open`] with the raw `GetLastError` code when
/// `OpenProcess` fails. The request is never retried with fewer rights.
pub fn open_execution(pid: u32) -> Result<Execution, SysError> {
    let access = PROCESS_CREATE_THREAD
        | PROCESS_QUERY_INFORMATION
        | PROCESS_VM_OPERATION
        | PROCESS_VM_READ
        | PROCESS_VM_WRITE
        | PROCESS_SYNCHRONIZE;
    // SAFETY: `OpenProcess` is called with a valid access mask, no handle
    // inheritance, and the caller-supplied pid. The returned handle is owned
    // by the `Execution` value.
    let handle = unsafe { OpenProcess(access, FALSE, pid) };
    if handle.is_null() {
        return Err(SysError::Open(os_failure("OpenProcess")));
    }
    Ok(Execution {
        handle: Some(handle as isize),
    })
}

/// Calls a function in the target process and returns its integer result.
///
/// The caller must have validated the address, the argument count, and the
/// ABI. The mechanism maps the stub, creates one remote thread, waits for it,
/// reads the result, and frees every allocation it created. If the wait fails,
/// the thread may still be running and both remote pages are abandoned and
/// reported as [`SysError::Leak`] instead of being freed.
///
/// This is [`call_typed`] with only 64-bit integer declarations.
pub fn call(
    execution: &Execution,
    process: &Process,
    function: u64,
    args: &[u64],
    abi: Abi,
    wide_arguments: &[usize],
) -> CallOutcome {
    let signature = Signature {
        wide_arguments,
        ..Signature::default()
    };
    call_typed(execution, process, function, args, abi, &signature)
}

/// Calls a function in the target process with declared argument and return
/// types.
///
/// Like [`call`], with floating-point arguments and a floating-point return
/// value. On `x86_64` the stub loads `XMM0`-`XMM3` with arguments 0-3 as well
/// as the general registers when any argument is floating-point, and stores
/// `XMM0` as the result for a floating-point return. On `x86` floating-point
/// arguments are stack slots, and the stub pops a floating-point return from
/// `ST0`. A `float` result is returned in the low 32 bits.
///
/// This is [`call_prototype`] without structs.
pub fn call_typed(
    execution: &Execution,
    process: &Process,
    function: u64,
    args: &[u64],
    abi: Abi,
    signature: &Signature<'_>,
) -> CallOutcome {
    call_prototype(
        execution,
        process,
        function,
        args,
        abi,
        signature,
        &Prototype::new(),
        &mut [],
    )
}

/// Calls a function in the target process with declared argument and return
/// types, structs and a variadic parameter list.
///
/// Like [`call_typed`], and:
///
/// - A struct argument's slot holds 0 and its bytes come from `prototype`.
///   On `x86` the stub copies it onto the stack. On `x86_64` a struct of 1,
///   2, 4 or 8 bytes is passed as an integer and any other as the address of
///   a copy in the call's data page.
/// - A struct return is written into `result`, which must be exactly its
///   size (and empty without one). A struct of 1, 2, 4 or 8 bytes comes back
///   in `EDX:EAX` or `RAX`, any other through a buffer in the data page
///   whose address is the hidden first argument. The outcome's value is then
///   0.
/// - On `x86`, what MSVC and MinGW place differently is refused: a struct
///   argument to a `fastcall` function, a struct returned by a `thiscall` or
///   `fastcall` function, and a returned struct that holds a single `float`
///   or `double`; so is a variadic function that is not `cdecl`.
#[allow(clippy::too_many_arguments)] // the 0.5 call shape plus the prototype and its result
pub fn call_prototype(
    execution: &Execution,
    process: &Process,
    function: u64,
    args: &[u64],
    abi: Abi,
    signature: &Signature<'_>,
    prototype: &Prototype<'_>,
    result: &mut [u8],
) -> CallOutcome {
    let mut state = RemoteState::new(execution.raw() as HANDLE, page_size());
    let request = Request {
        function,
        args,
        abi,
        signature,
        prototype,
    };
    let outcome = call_inner(&mut state, process, &request, result);
    let cleanup = state.cleanup();
    CallOutcome {
        result: outcome,
        cleanup,
    }
}

/// One call request as the caller made it.
struct Request<'a> {
    function: u64,
    args: &'a [u64],
    abi: Abi,
    signature: &'a Signature<'a>,
    prototype: &'a Prototype<'a>,
}

/// Remote allocations and thread owned by one call.
struct RemoteState {
    process: HANDLE,
    page: usize,
    stub: Option<usize>,
    result: Option<usize>,
    thread: Option<isize>,
    thread_created: bool,
    thread_finished: bool,
}

impl RemoteState {
    fn new(process: HANDLE, page: usize) -> Self {
        Self {
            process,
            page,
            stub: None,
            result: None,
            thread: None,
            thread_created: false,
            thread_finished: false,
        }
    }

    /// Allocates `size` bytes at `address`, or anywhere when it is 0.
    fn allocate_at(&self, address: usize, size: usize) -> Result<usize, SysError> {
        // SAFETY: the process handle was opened with PROCESS_VM_OPERATION, the
        // size is page-aligned, and the type/protection combination is valid.
        let pointer = unsafe {
            VirtualAllocEx(
                self.process,
                address as *const core::ffi::c_void,
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if pointer.is_null() {
            return Err(SysError::Platform(os_failure("VirtualAllocEx")));
        }
        Ok(pointer as usize)
    }

    /// Allocates one page anywhere in the target.
    fn allocate_any(&self) -> Result<usize, SysError> {
        self.allocate_at(0, self.page)
    }

    /// Tries to place the stub within `rel32` range of the function.
    ///
    /// A direct `call rel32` is not subject to Control Flow Guard and does not
    /// need `ENDBR64` on CET-IBT systems. Placement is best-effort: when no
    /// hint succeeds, the stub is allocated anywhere and the call is encoded
    /// indirectly.
    fn allocate_near(&self, function: u64) -> Result<usize, SysError> {
        const GRANULARITY: u64 = 0x1_0000;
        let base = function & !(GRANULARITY - 1);
        for index in 0..8u64 {
            let step = (index / 2 + 1) * 0x10_0000;
            let hint = if index % 2 == 0 {
                base.saturating_sub(step)
            } else {
                base.saturating_add(step)
            };
            let Ok(hint) = usize::try_from(hint) else {
                continue;
            };
            if hint == 0 {
                continue;
            }
            if let Ok(address) = self.allocate_at(hint, self.page) {
                return Ok(address);
            }
        }
        self.allocate_any()
    }

    /// Changes the stub page to read/execute and flushes the instruction cache.
    fn make_executable(&self, address: usize) -> Result<(), SysError> {
        let mut previous = 0u32;
        // SAFETY: `address` is a committed page owned by the target and the
        // old-protection out pointer is a valid `u32`.
        let changed = unsafe {
            VirtualProtectEx(
                self.process,
                address as *const core::ffi::c_void,
                self.page,
                PAGE_EXECUTE_READ,
                &mut previous,
            )
        };
        if changed == FALSE {
            return Err(SysError::Platform(os_failure("VirtualProtectEx")));
        }
        // SAFETY: the page is now executable and belongs to the target
        // process handle opened for VM operations.
        let flushed = unsafe {
            FlushInstructionCache(self.process, address as *const core::ffi::c_void, self.page)
        };
        if flushed == FALSE {
            return Err(SysError::Platform(os_failure("FlushInstructionCache")));
        }
        Ok(())
    }

    /// Starts one remote thread at `address`.
    fn create_thread(&self, address: usize) -> Result<isize, SysError> {
        // SAFETY: `address` points at the generated stub. On x86, Windows
        // enters a thread start routine with the `stdcall` convention and one
        // ignored `lpParameter`, and the x86 stub preserves that frame and
        // returns with `ret 4`; on x64 the Microsoft x64 convention applies,
        // the stub ends with a plain `ret`, and the caller cleans up. The
        // `extern "system"` function-pointer type matches both.
        let start: LPTHREAD_START_ROUTINE = Some(unsafe {
            std::mem::transmute::<usize, unsafe extern "system" fn(*mut core::ffi::c_void) -> u32>(
                address,
            )
        });
        // SAFETY: the handle has PROCESS_CREATE_THREAD, no security
        // attributes are required, and the stub is executable in the target.
        let thread = unsafe {
            CreateRemoteThread(
                self.process,
                std::ptr::null(),
                0,
                start,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
            )
        };
        if thread.is_null() {
            return Err(SysError::Platform(os_failure("CreateRemoteThread")));
        }
        Ok(thread as isize)
    }

    /// Waits for the remote thread to exit.
    fn wait(&self, thread: isize) -> Result<(), SysError> {
        // SAFETY: `thread` is a valid thread handle and `INFINITE` disables
        // the timeout.
        let result = unsafe { WaitForSingleObject(thread as HANDLE, INFINITE) };
        if result != WAIT_OBJECT_0 {
            return Err(SysError::Platform(os_failure("WaitForSingleObject")));
        }
        Ok(())
    }

    /// Reads the remote thread's exit code.
    fn exit_code(&self, thread: isize) -> Result<u32, SysError> {
        let mut code = 0u32;
        // SAFETY: the thread handle is valid and the out pointer is writable.
        let ok = unsafe { GetExitCodeThread(thread as HANDLE, &mut code) };
        if ok == FALSE {
            return Err(SysError::Platform(os_failure("GetExitCodeThread")));
        }
        Ok(code)
    }

    /// Frees one remote allocation.
    fn free(&self, address: usize) -> Result<(), SysError> {
        // SAFETY: `address` was returned by `VirtualAllocEx` for this process
        // and is released exactly once; `MEM_RELEASE` requires a size of 0.
        let ok = unsafe {
            VirtualFreeEx(
                self.process,
                address as *mut core::ffi::c_void,
                0,
                MEM_RELEASE,
            )
        };
        if ok == FALSE {
            return Err(SysError::Platform(os_failure("VirtualFreeEx")));
        }
        Ok(())
    }

    /// Closes the thread handle and frees both allocations when it is safe.
    ///
    /// When the wait failed, the thread may still be running, so the remote
    /// memory is deliberately leaked and reported. The thread handle is still
    /// closed; closing it does not stop the thread.
    fn cleanup(&mut self) -> Option<SysError> {
        let mut failures = Failures::default();
        let thread_may_run = self.thread.is_some() && !self.thread_finished;

        if thread_may_run {
            let _ = self.stub.take();
            let _ = self.result.take();
            // The leak is the contract the caller needs; record it before the
            // close attempt so a rare `CloseHandle` failure cannot mask it.
            failures.record_error(Some(SysError::Leak {
                operation: "VirtualFreeEx",
                reason: "the remote thread may still be running",
            }));
            if let Some(thread) = self.thread.take() {
                failures.record(close_handle(thread));
            }
            return failures.into_option();
        }
        if let Some(thread) = self.thread.take() {
            failures.record(close_handle(thread));
        }
        if let Some(address) = self.result.take() {
            failures.record(self.free(address));
        }
        if let Some(address) = self.stub.take() {
            failures.record(self.free(address));
        }
        failures.into_option()
    }
}

impl Drop for RemoteState {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = close_handle(thread);
        }
        // Panic safety only: the explicit cleanup always runs on the normal
        // path. Never free memory while a thread may still be using it.
        if !self.thread_created || self.thread_finished {
            if let Some(address) = self.result.take() {
                let _ = self.free(address);
            }
            if let Some(address) = self.stub.take() {
                let _ = self.free(address);
            }
        }
    }
}

/// Validates arguments, builds and runs the stub, and reads the result.
fn call_inner(
    state: &mut RemoteState,
    process: &Process,
    request: &Request<'_>,
    result: &mut [u8],
) -> Result<u64, SysError> {
    let Request {
        function,
        args,
        abi,
        signature,
        prototype,
    } = *request;
    if args.len() > MAX_ARGUMENTS {
        return Err(SysError::InvalidArgument {
            index: MAX_ARGUMENTS,
            reason: "at most six arguments are supported",
        });
    }
    #[cfg(target_arch = "x86_64")]
    {
        if abi != Abi::Auto {
            return Err(SysError::Unsupported {
                operation: "remote call",
                reason: "only the platform default ABI is supported on x86_64",
            });
        }
        if !signature.wide_arguments.is_empty() {
            return Err(SysError::Unsupported {
                operation: "remote call",
                reason: "64-bit argument specifications only apply to 32-bit x86 targets",
            });
        }
    }
    let classes = Classes::resolve_prototype(args.len(), signature, prototype)?;
    classes.check_f32(args)?;
    classes.check_struct_slots(args)?;
    classes.check_result_buffer(args.len(), result.len())?;
    let structs = struct_bytes(prototype.struct_arguments());
    // Refuse what the convention cannot place before anything is allocated.
    generate(0, function, 0, args, abi, &classes, &structs)?;

    let stub_address = state.allocate_near(function)?;
    state.stub = Some(stub_address);
    let result_address = state.allocate_any()?;
    state.result = Some(result_address);

    let generated = generate(
        stub_address,
        function,
        result_address,
        args,
        abi,
        &classes,
        &structs,
    )?;
    if generated.stub.bytes.len() > state.page || generated.data_end > state.page {
        return Err(SysError::Unsupported {
            operation: "remote call",
            reason: "the generated stub or its data does not fit in one page",
        });
    }
    if !generated.copies.is_empty() {
        process
            .write(
                Address::new((result_address + RESULT_BLOCK) as u64),
                &generated.copies,
            )
            .map_err(inspect("Process::write"))?;
    }
    process
        .write(Address::new(stub_address as u64), &generated.stub.bytes)
        .map_err(inspect("Process::write"))?;
    state.make_executable(stub_address)?;

    let thread = state.create_thread(stub_address)?;
    state.thread = Some(thread);
    state.thread_created = true;
    state.wait(thread)?;
    state.thread_finished = true;

    let exit_code = state.exit_code(thread)?;
    if exit_code != 0 {
        return Err(SysError::CallFailed(CallStatus::ThreadExit(exit_code)));
    }
    let (value, completed) = read_result(process, result_address)?;
    if completed == 0 {
        return Err(SysError::CallFailed(CallStatus::NoCompletion));
    }
    match generated.returned {
        Returned::Value => Ok(classes.mask_result(value)),
        Returned::Registers => {
            store_low(result, value);
            Ok(0)
        }
        Returned::Memory(buffer) => {
            read_bytes(process, buffer, result)?;
            Ok(0)
        }
    }
}

/// Where the result of a generated call comes back.
enum Returned {
    /// The stored result is the call's value.
    Value,
    /// The stored result holds a struct returned in registers.
    Registers,
    /// A struct was returned through the buffer at this address.
    Memory(usize),
}

/// A generated stub and what goes into the data page beside its result
/// block.
struct Generated {
    stub: GeneratedStub,
    /// The struct copies, written right after the result block.
    copies: Vec<u8>,
    /// The first data-page offset past the copies and the return buffer.
    data_end: usize,
    returned: Returned,
}

/// Builds the stub for the host architecture.
///
/// The data page holds, from its start, the 16-byte result block, the
/// struct copies, then the struct return buffer, each 16-byte aligned.
#[cfg(target_arch = "x86_64")]
fn generate(
    stub_address: usize,
    function: u64,
    result: usize,
    args: &[u64],
    _abi: Abi,
    classes: &Classes,
    structs: &StructBytes<'_>,
) -> Result<Generated, SysError> {
    let mut placed = Win64::place(args, classes, structs);
    let copies_at = result + RESULT_BLOCK;
    let buffer = copies_at + placed.copy_len();
    placed.bind(copies_at as u64, buffer as u64);
    let mut copies = vec![0u8; placed.copy_len()];
    placed.write_copies(structs, &mut copies);
    let vectors = stub::VectorUse {
        arguments: placed.vectors,
        result: classes.result().is_some(),
    };
    let (returned, buffer_len) = match classes.struct_result() {
        None => (Returned::Value, 0),
        Some(shape) if placed.hidden => (Returned::Memory(buffer), round_up(shape.size, 16)),
        Some(_) => (Returned::Registers, 0),
    };
    Ok(Generated {
        stub: stub::build_x64(
            stub_address as u64,
            function,
            result as u64,
            placed.positions(),
            vectors,
        ),
        copies,
        data_end: RESULT_BLOCK + placed.copy_len() + buffer_len,
        returned,
    })
}

/// Builds the 32-bit stub for the host architecture.
///
/// The data page holds the 16-byte result block, then the struct return
/// buffer.
#[cfg(target_arch = "x86")]
fn generate(
    stub_address: usize,
    function: u64,
    result: usize,
    args: &[u64],
    abi: Abi,
    classes: &Classes,
    structs: &StructBytes<'_>,
) -> Result<Generated, SysError> {
    let function = u32::try_from(function).map_err(|_| SysError::InvalidAddress {
        address: function,
        reason: "the function address does not fit in a 32-bit target",
    })?;
    let stub_address = u32::try_from(stub_address).map_err(|_| SysError::InvalidAddress {
        address: u64::from(stub_address as u32),
        reason: "the stub address does not fit in a 32-bit target",
    })?;
    let result_address = u32::try_from(result).map_err(|_| SysError::InvalidAddress {
        address: result as u64,
        reason: "the result address does not fit in a 32-bit target",
    })?;

    let mut layout = x86_args::build(X86Abi::from(abi), args, classes, structs)?;
    let buffer = result + RESULT_BLOCK;
    layout.set_hidden(result_address.wrapping_add(RESULT_BLOCK as u32));
    let (returned, buffer_len) = match classes.struct_result() {
        None => (Returned::Value, 0),
        Some(shape) if layout.hidden => (Returned::Memory(buffer), round_up(shape.size, 16)),
        Some(_) => (Returned::Registers, 0),
    };
    Ok(Generated {
        stub: stub::build_x86(
            stub_address,
            function,
            result_address,
            &layout,
            classes.result(),
        ),
        copies: Vec::new(),
        data_end: RESULT_BLOCK + buffer_len,
        returned,
    })
}

/// Reads a struct returned through the buffer at `address`.
fn read_bytes(process: &Process, address: usize, result: &mut [u8]) -> Result<(), SysError> {
    process
        .read(Address::new(address as u64), result)
        .map_err(inspect("Process::read"))
}

/// Reads `{ result: u64, completed: u64 }` from the result allocation.
fn read_result(process: &Process, address: usize) -> Result<(u64, u64), SysError> {
    let mut bytes = [0u8; 16];
    match process.read(Address::new(address as u64), &mut bytes) {
        Ok(()) => {}
        Err(source) => {
            if !process.is_alive() {
                return Err(SysError::CallFailed(CallStatus::Exited));
            }
            return Err(SysError::Inspect {
                operation: "Process::read",
                source: Box::new(source),
            });
        }
    }
    let mut value = [0u8; 8];
    value.copy_from_slice(&bytes[..8]);
    let mut flag = [0u8; 8];
    flag.copy_from_slice(&bytes[8..]);
    Ok((u64::from_le_bytes(value), u64::from_le_bytes(flag)))
}

/// Returns the target's page size.
fn page_size() -> usize {
    let mut info = MaybeUninit::<SYSTEM_INFO>::uninit();
    // SAFETY: `GetSystemInfo` fills the entire `SYSTEM_INFO` value.
    unsafe { GetSystemInfo(info.as_mut_ptr()) };
    // SAFETY: the call above initialized every field.
    let info = unsafe { info.assume_init() };
    usize::try_from(info.dwPageSize).unwrap_or(4096)
}

/// Closes one kernel handle.
fn close_handle(handle: isize) -> Result<(), SysError> {
    // SAFETY: `handle` is owned by the calling type and closed exactly once.
    let ok = unsafe { CloseHandle(handle as HANDLE) };
    if ok == FALSE {
        return Err(SysError::Platform(os_failure("CloseHandle")));
    }
    Ok(())
}

/// Captures the current thread's last Windows error.
fn os_failure(operation: &'static str) -> OsFailure {
    let code = io::Error::last_os_error()
        .raw_os_error()
        .map_or(-1, i64::from);
    OsFailure::new(operation, code)
}
