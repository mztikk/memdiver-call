//! Windows injection mechanism: remote-thread execution, i686 thread
//! hijacking, local-loader import helpers, file identity and instruction-cache
//! flush.
//!
//! This module owns thread control and local Win32 calls only; every remote
//! memory operation goes through `memdiver::Process` (no private
//! `VirtualAllocEx`/`WriteProcessMemory` wrappers where memdiver has them).
//! Faithful port of Grimoire's `execution.rs` and the mechanism half of its
//! `win.rs` (`reports/inj-i1-design/parity.md` sections 2-3).

use std::ffi::{CStr, c_void};
use std::ptr::{null, null_mut};

use memdiver::{Address, Process};
use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GetModuleFileNameW, GetModuleHandleExW,
    GetModuleHandleW, GetProcAddress, LoadLibraryW,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_FREE, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, VirtualQueryEx,
};
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, OpenProcess, PROCESS_CREATE_THREAD,
    PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    WaitForSingleObject,
};

use crate::error::{CallFailure, FileIdentity, LocalModule, SysError};

/// Maximum wide-path length (the source's `MAX_WIDE_PATH`).
const MAX_WIDE_PATH: usize = 32_768;

/// An owned process handle with exactly the rights injection needs (the
/// source's `open_process` mask).
#[derive(Debug)]
pub struct InjectorHandle {
    handle: HANDLE,
    pid: u32,
}

// SAFETY: the handle is exclusively owned by this value and closed on drop;
// the Win32 calls used here are thread-safe on a process handle, so sharing
// the owner across threads is sound.
unsafe impl Send for InjectorHandle {}
// SAFETY: as above; all calls take `&self` and Win32 synchronises them.
unsafe impl Sync for InjectorHandle {}

impl InjectorHandle {
    /// Opens the target process with the injection access mask.
    pub fn open(pid: u32) -> Result<Self, SysError> {
        let handle = unsafe {
            // SAFETY: requests only the documented access rights for an
            // existing process; no inherited handles or security attributes.
            OpenProcess(
                PROCESS_CREATE_THREAD
                    | PROCESS_QUERY_INFORMATION
                    | PROCESS_VM_OPERATION
                    | PROCESS_VM_READ
                    | PROCESS_VM_WRITE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            // SAFETY: no preconditions.
            Err(SysError::os("open_process", unsafe { GetLastError() }))
        } else {
            Ok(Self { handle, pid })
        }
    }

    /// The process this handle was opened for.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// The raw process handle.
    #[must_use]
    pub fn raw(&self) -> HANDLE {
        self.handle
    }

    /// Remote-thread execution (the source's `remote_thread`): creates a
    /// thread at `start` with `argument`, waits `timeout_ms`, returns the
    /// thread exit code. Full-width addresses on x64 (the DWORD truncation
    /// applies only to the thread's exit code, never to its inputs).
    pub fn remote_thread(
        &self,
        start: u64,
        argument: u64,
        timeout_ms: u32,
    ) -> Result<u32, CallFailure> {
        // Checked narrowing to the build's pointer width FIRST: on an i686
        // build a high u64 must fail instead of silently truncating to a
        // wrong (or zero) address.
        let start = usize::try_from(start).map_err(|_| {
            CallFailure::new(
                SysError::msg(
                    "remote_thread",
                    "the thread start address exceeds the target address range",
                ),
                false,
            )
        })?;
        let argument = usize::try_from(argument).map_err(|_| {
            CallFailure::new(
                SysError::msg(
                    "remote_thread",
                    "the thread argument address exceeds the target address range",
                ),
                false,
            )
        })?;
        if start == 0 {
            return Err(CallFailure::new(
                SysError::msg("remote_thread", "the thread start address must not be zero"),
                false,
            ));
        }
        let start_fn: unsafe extern "system" fn(*mut c_void) -> u32 = unsafe {
            // SAFETY: both supported targets use the one-argument thread-start
            // calling convention for the generated stubs (i686 stdcall `ret 4`;
            // x64 Microsoft ABI). `start` is nonzero (checked after the
            // pointer-width narrowing above) and is a validated executable
            // address supplied by the orchestration layer, so transmuting it
            // to a non-null function pointer is sound.
            std::mem::transmute(start)
        };
        let thread = unsafe {
            // SAFETY: `start` and `argument` remain valid until this call
            // completes; optional attributes, stack size and thread id use
            // defaults.
            CreateRemoteThread(
                self.handle,
                null(),
                0,
                Some(start_fn),
                argument as *mut c_void,
                0,
                null_mut(),
            )
        };
        if thread.is_null() {
            // SAFETY: no preconditions.
            return Err(CallFailure::new(
                SysError::os("remote_thread", unsafe { GetLastError() }),
                false,
            ));
        }
        let thread = OwnedHandle(thread);
        let wait = unsafe {
            // SAFETY: the remote thread handle is live and the wait is bounded.
            WaitForSingleObject(thread.raw(), timeout_ms)
        };
        if wait != WAIT_OBJECT_0 {
            // Captured immediately: nothing may overwrite the thread's
            // last-error value before it is recorded.
            let wait_error = if wait == WAIT_TIMEOUT {
                None
            } else {
                // SAFETY: no preconditions.
                Some(unsafe { GetLastError() })
            };
            let code = if wait == WAIT_TIMEOUT {
                "remote_thread_timeout"
            } else {
                "remote_wait"
            };
            let message = format!(
                "remote thread wait returned {wait:#x}; argument memory was left allocated"
            );
            return Err(CallFailure::new(
                match wait_error {
                    None => SysError::msg(code, message),
                    Some(os_code) => SysError::os_msg(code, os_code, message),
                },
                true,
            ));
        }
        let mut exit_code = 0_u32;
        let ok = unsafe {
            // SAFETY: the completed thread handle is live and exit_code is
            // valid output storage.
            GetExitCodeThread(thread.raw(), &raw mut exit_code)
        };
        if ok == 0 {
            // SAFETY: no preconditions.
            return Err(CallFailure::new(
                SysError::os("remote_exit_code", unsafe { GetLastError() }),
                false,
            ));
        }
        Ok(exit_code)
    }

    /// Thread hijack execution (the source's `hijack_thread`): redirects the
    /// target's first thread through the generated i686 trampoline and waits
    /// for its completion marker. i686 only (DL-004); all remote memory goes
    /// through `process`.
    ///
    /// On every failure where the hijacked thread may still be executing, the
    /// trampoline allocation is intentionally kept (`allocations were left
    /// in place`) and `argument_in_use` is `true`.
    pub fn hijack_thread(
        &self,
        process: &Process,
        pid: u32,
        start: u64,
        argument: u64,
        timeout_ms: u32,
    ) -> Result<u32, CallFailure> {
        #[cfg(not(target_arch = "x86"))]
        {
            let _ = (process, pid, start, argument, timeout_ms);
            Err(CallFailure::new(
                SysError::msg(
                    "unsupported",
                    "thread hijacking is i686-only (DL-004); use RemoteThread on x64",
                ),
                false,
            ))
        }
        #[cfg(target_arch = "x86")]
        {
            if self.pid != pid || process.pid() != pid {
                return Err(CallFailure::new(
                    SysError::msg(
                        "hijack_target_mismatch",
                        "the process handle, memory handle and thread pid must name the same target",
                    ),
                    false,
                ));
            }
            let start = u32::try_from(start).map_err(|_| {
                CallFailure::new(
                    SysError::msg(
                        "hijack_narrow",
                        "the entry address exceeds the 32-bit i686 address range",
                    ),
                    false,
                )
            })?;
            let argument = u32::try_from(argument).map_err(|_| {
                CallFailure::new(
                    SysError::msg(
                        "hijack_narrow",
                        "the context address exceeds the 32-bit i686 address range",
                    ),
                    false,
                )
            })?;
            hijack::run(self, process, pid, start, argument, timeout_ms)
        }
    }

    /// Flushes the target's instruction cache (GAPS-001: memdiver exposes no
    /// flush primitive; the source called `FlushInstructionCache` after
    /// writing generated code).
    pub fn flush_instruction_cache(&self, base: usize, len: usize) -> Result<(), SysError> {
        let ok = unsafe {
            // SAFETY: the range is a live remote allocation the caller wrote;
            // the call only flushes caches.
            FlushInstructionCache(self.handle, base as *const c_void, len)
        };
        if ok == 0 {
            // SAFETY: no preconditions.
            Err(SysError::os("cache_flush", unsafe { GetLastError() }))
        } else {
            Ok(())
        }
    }
}

impl Drop for InjectorHandle {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns one live handle and closes it exactly once.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// An owned kernel handle (thread/snapshot handles, the source's
/// `OwnedHandle`).
pub(crate) struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns one live handle and closes it exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Loads a module into the injector's own process (the source's
/// `load_local`; references are kept so resolved exports stay valid).
pub fn load_library_local(name: &[u16]) -> Result<LocalModule, SysError> {
    require_terminated(name, "load_library_local")?;
    let module = unsafe {
        // SAFETY: the dependency name is NUL-terminated; the reference is
        // kept for the process lifetime so resolved exports remain valid.
        LoadLibraryW(name.as_ptr())
    };
    if module.is_null() {
        // SAFETY: no preconditions; captures the failing load's error.
        let os_code = unsafe { GetLastError() };
        Err(SysError::os_msg(
            "load_library_local",
            os_code,
            format!("local LoadLibraryW failed for {name:?}"),
        ))
    } else {
        Ok(LocalModule(module as usize))
    }
}

/// Resolves a named export in a locally loaded module (the source's
/// `resolve_named` lookup).
pub fn get_proc_address_name(module: LocalModule, name: &CStr) -> Result<usize, SysError> {
    let procedure = unsafe {
        // SAFETY: module is live and the import name is terminated.
        GetProcAddress(module.raw() as HANDLE, name.as_ptr().cast())
    };
    match procedure {
        Some(address) => Ok(address as usize),
        None => {
            // SAFETY: no preconditions; captures the failed lookup's error.
            let os_code = unsafe { GetLastError() };
            Err(SysError::os_msg(
                "get_proc_address",
                os_code,
                format!("import {name:?} was not found"),
            ))
        }
    }
}

/// Resolves an ordinal export in a locally loaded module (the source's
/// `resolve_ordinal` lookup; the documented low-pointer form). Ordinals
/// outside the 16-bit range would be reinterpreted by `GetProcAddress` as a
/// string pointer and are rejected first.
pub fn get_proc_address_ordinal(module: LocalModule, ordinal: u32) -> Result<usize, SysError> {
    if ordinal > u64::from(u16::MAX) as u32 {
        return Err(SysError::msg(
            "get_proc_address",
            format!("ordinal {ordinal} is outside the 16-bit ordinal range"),
        ));
    }
    let procedure = unsafe {
        // SAFETY: ordinal imports use the documented low-pointer form.
        GetProcAddress(module.raw() as HANDLE, ordinal as usize as *const u8)
    };
    match procedure {
        Some(address) => Ok(address as usize),
        None => {
            // SAFETY: no preconditions; captures the failed lookup's error.
            let os_code = unsafe { GetLastError() };
            Err(SysError::os_msg(
                "get_proc_address",
                os_code,
                format!("ordinal {ordinal} was not found"),
            ))
        }
    }
}

/// Identifies the module containing a local address (the source's
/// `verify_procedure` step).
pub fn module_from_address(address: usize) -> Result<LocalModule, SysError> {
    let mut module: HANDLE = null_mut();
    let found = unsafe {
        // SAFETY: FROM_ADDRESS resolves the module containing the address and
        // writes a live module handle.
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            address as *const u16,
            &raw mut module,
        )
    };
    if found == 0 || module.is_null() {
        // SAFETY: no preconditions; captures the failed lookup's error.
        let os_code = unsafe { GetLastError() };
        Err(SysError::os_msg(
            "module_from_address",
            os_code,
            "could not identify an import's actual module",
        ))
    } else {
        Ok(LocalModule(module as usize))
    }
}

/// The file path of a locally loaded module as native wide units (the
/// source's `local_module_path`, kept lossless: the lossy form is only for
/// display).
pub fn module_file_name(module: LocalModule) -> Result<Vec<u16>, SysError> {
    let mut buffer = vec![0_u16; MAX_WIDE_PATH];
    let written = unsafe {
        // SAFETY: the module is live and buffer has its declared capacity.
        GetModuleFileNameW(
            module.raw() as HANDLE,
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        )
    };
    if written == 0 || written as usize >= buffer.len() {
        // SAFETY: no preconditions; captures the failed query's error.
        let os_code = unsafe { GetLastError() };
        return Err(SysError::os_msg(
            "module_file_name",
            os_code,
            "could not read an import module path",
        ));
    }
    buffer.truncate(written as usize);
    Ok(buffer)
}

/// Resolves `kernel32!LoadLibraryW` in the injector's own process (the
/// source's `inject_inner` step).
pub fn load_library_w_address() -> Result<usize, SysError> {
    let name: Vec<u16> = crate::trampoline::wide("kernel32.dll");
    let kernel32 = unsafe {
        // SAFETY: `name` is NUL-terminated and the system module is loaded in
        // every Windows process. No module reference is released.
        GetModuleHandleW(name.as_ptr())
    };
    if kernel32.is_null() {
        // SAFETY: no preconditions.
        return Err(SysError::os("kernel32_module", unsafe { GetLastError() }));
    }
    let procedure = unsafe {
        // SAFETY: the module handle is live and the static C string is terminated.
        GetProcAddress(kernel32, c"LoadLibraryW".as_ptr().cast())
    };
    match procedure {
        Some(address) => Ok(address as usize),
        // SAFETY: no preconditions.
        None => Err(SysError::os("load_library_address", unsafe {
            GetLastError()
        })),
    }
}

/// File identity for `same_file` (the source's `file_identity`). Accepts
/// unterminated native wide units (as `OsStr::encode_wide` produces) and
/// terminates them at this FFI boundary; embedded NULs are still rejected.
pub fn file_identity(path: &[u16]) -> Result<FileIdentity, SysError> {
    if path.is_empty() || path.contains(&0) {
        return Err(SysError::msg(
            "file_identity",
            "the wide path must be non-empty with no embedded NUL",
        ));
    }
    let mut terminated = path.to_vec();
    terminated.push(0);
    let path = &terminated[..];
    let handle = unsafe {
        // SAFETY: opens only the named existing file for attribute reading;
        // the sharing mode allows other processes to keep their handles.
        CreateFileW(
            path.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: no preconditions.
        return Err(SysError::os("file_identity_open", unsafe {
            GetLastError()
        }));
    }
    let handle = OwnedHandle(handle);
    let mut information: BY_HANDLE_FILE_INFORMATION = unsafe {
        // SAFETY: zero initialization is valid for the output structure and
        // the live handle accepts attribute queries.
        std::mem::zeroed()
    };
    let ok = unsafe {
        // SAFETY: output points to a valid structure of the expected type.
        GetFileInformationByHandle(handle.raw(), &raw mut information)
    };
    if ok == 0 {
        // SAFETY: no preconditions.
        return Err(SysError::os("file_identity", unsafe { GetLastError() }));
    }
    let index =
        (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow);
    let size = (u64::from(information.nFileSizeHigh) << 32) | u64::from(information.nFileSizeLow);
    let last_write = (u64::from(information.ftLastWriteTime.dwHighDateTime) << 32)
        | u64::from(information.ftLastWriteTime.dwLowDateTime);
    Ok(FileIdentity {
        volume: information.dwVolumeSerialNumber,
        index,
        size,
        last_write,
    })
}

/// One queried virtual region (the `VirtualQueryEx` fields the mapping scan
/// needs beyond memdiver's `Region` — notably `AllocationBase`, GAPS-006).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtualRegion {
    /// The region's base address.
    pub base: u64,
    /// The region size in bytes (at least 1).
    pub size: u64,
    /// The base of the allocation the region belongs to.
    pub allocation_base: u64,
    /// Whether the region is committed (`MEM_COMMIT`).
    pub committed: bool,
    /// Whether the region is private (`MEM_PRIVATE`).
    pub private: bool,
    /// Whether the region is free (`MEM_FREE`).
    pub free: bool,
}

/// Queries one virtual region of the target (the source's `VirtualQueryEx`
/// step in `manual_mapping_exists`). Returns `Ok(None)` for an ordinary gap
/// (the source's loop skips 64 KiB). Any other query failure is terminal and
/// carries its Win32 code — on x64 the scan would otherwise step through an
/// unbounded address space while the target is gone.
///
/// # Errors
///
/// Returns `virtual_query` with the raw code when the query fails for a
/// reason other than "no such region".
pub fn virtual_query(
    process: &InjectorHandle,
    address: u64,
) -> Result<Option<VirtualRegion>, SysError> {
    let mut information: MEMORY_BASIC_INFORMATION = unsafe {
        // SAFETY: all-zero initialization is valid for the output structure,
        // which VirtualQueryEx fully writes on success.
        std::mem::zeroed()
    };
    let queried = unsafe {
        // SAFETY: `information` is writable with its exact documented size;
        // this only queries the selected process's address space.
        VirtualQueryEx(
            process.raw(),
            address as usize as *const c_void,
            &raw mut information,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if queried == 0 {
        // SAFETY: no preconditions; captured to tell a gap from a failure.
        let os_code = unsafe { GetLastError() };
        if os_code == ERROR_INVALID_PARAMETER {
            return Ok(None);
        }
        return Err(SysError::os("virtual_query", os_code));
    }
    let base = information.BaseAddress as usize as u64;
    let size = information.RegionSize.max(1) as u64;
    Ok(Some(VirtualRegion {
        base,
        size,
        allocation_base: information.AllocationBase as usize as u64,
        committed: information.State == MEM_COMMIT,
        private: information.Type == MEM_PRIVATE,
        free: information.State == MEM_FREE,
    }))
}

/// Rejects empty or unterminated wide strings before they reach a Win32 API
/// that reads past the slice (the SAFETY comments of the local helpers rely
/// on termination).
fn require_terminated(name: &[u16], code: &'static str) -> Result<(), SysError> {
    if name.is_empty() || name.last() != Some(&0) {
        return Err(SysError::msg(
            code,
            "the wide name must be non-empty and NUL-terminated",
        ));
    }
    Ok(())
}

/// A `memdiver` remote allocation that can be deliberately kept (the source's
/// `RemoteAllocation`/`ExecutionAllocation` guards): dropping frees, `keep`
/// leaks on purpose when a remote thread may still be executing.
#[derive(Debug)]
pub struct KeepableAllocation<'p> {
    inner: Option<memdiver::Allocation<'p>>,
}

impl<'p> KeepableAllocation<'p> {
    /// Wraps a remote allocation (frees on drop unless `keep` is called).
    #[must_use]
    pub fn new(allocation: memdiver::Allocation<'p>) -> Self {
        Self {
            inner: Some(allocation),
        }
    }

    /// The allocation base.
    #[must_use]
    pub fn base(&self) -> Address {
        self.inner
            .as_ref()
            .map(memdiver::Allocation::base)
            .unwrap_or(Address::NULL)
    }

    /// Marks the allocation as intentionally kept: it is deliberately leaked
    /// and never freed (the target may still be executing out of it).
    pub fn keep(&mut self) {
        if let Some(allocation) = self.inner.take() {
            std::mem::forget(allocation);
        }
    }
}

/// Reads a u32 from the target (the source's `read_remote_u32`); the read
/// cause is kept so callers can attach it.
#[cfg(target_arch = "x86")]
pub(crate) fn read_remote_u32(process: &Process, address: u32) -> Result<u32, memdiver::Error> {
    process.read_value::<u32>(Address::new(u64::from(address)))
}

/// Writes bytes and verifies them by reading them back exactly (the source's
/// `write_checked`, hijack codes and message preserved).
#[cfg(target_arch = "x86")]
pub(crate) fn write_checked(process: &Process, address: u32, bytes: &[u8]) -> Result<(), SysError> {
    let base = Address::new(u64::from(address));
    process.write(base, bytes).map_err(|source| {
        let message = source.to_string();
        SysError::with_source("hijack_write", message, source)
    })?;
    let mut read_back = vec![0_u8; bytes.len()];
    // The source reports read failures and mismatches with the same code and
    // message; the I/O cause stays in the source chain.
    process.read(base, &mut read_back).map_err(|source| {
        SysError::with_source(
            "hijack_write_mismatch",
            "hijack bytes did not read back exactly",
            source,
        )
    })?;
    if read_back != bytes {
        return Err(SysError::msg(
            "hijack_write_mismatch",
            "hijack bytes did not read back exactly",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unterminated_wide_names_are_rejected() {
        assert!(load_library_local(&[b'a' as u16]).is_err());
        assert!(load_library_local(&[]).is_err());
        assert!(file_identity(&[b'a' as u16]).is_err());
    }

    #[test]
    fn ordinals_outside_the_16_bit_range_are_rejected() {
        let error = get_proc_address_ordinal(LocalModule(0), 0x1_0000).expect_err("range");
        assert_eq!(error.code, "get_proc_address");
    }

    #[test]
    fn zero_start_addresses_are_rejected_before_transmute() {
        let handle = InjectorHandle::open(std::process::id()).expect("own process");
        let failure = handle.remote_thread(0, 0, 1).expect_err("zero start");
        assert_eq!(failure.error.code, "remote_thread");
    }

    #[test]
    fn kept_allocations_stay_allocated_and_dropped_ones_are_released() {
        use memdiver::{Process, Protection};

        let process = Process::open(std::process::id()).expect("own process");
        let handle = InjectorHandle::open(std::process::id()).expect("own process");
        // keep() must LEAK the allocation: the region stays committed.
        let allocation = process
            .allocate(0x1000, Protection::READ | Protection::WRITE)
            .expect("allocate");
        let mut kept = KeepableAllocation::new(allocation);
        let base = kept.base().get();
        kept.keep();
        drop(kept);
        // The guard is gone: a no-op keep() would have freed the region here.
        let region = virtual_query(&handle, base)
            .expect("kept region query must succeed")
            .expect("kept region must exist");
        assert!(region.committed, "a kept allocation must remain committed");

        // Dropping (the normal path) must release it to MEM_FREE.
        let allocation = process
            .allocate(0x1000, Protection::READ | Protection::WRITE)
            .expect("allocate");
        let freed = KeepableAllocation::new(allocation);
        let base = freed.base().get();
        drop(freed);
        let region = virtual_query(&handle, base)
            .expect("freed region query must succeed")
            .expect("freed region must exist");
        assert!(
            region.free,
            "a dropped allocation must be released to MEM_FREE"
        );
    }
}

#[cfg(target_arch = "x86")]
mod hijack {
    //! The i686 thread hijack (ported from the source's `hijack_thread`).

    use windows_sys::Win32::Foundation::{
        GetLastError, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_X86, GetThreadContext, SetThreadContext,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessIdOfThread, OpenThread, ResumeThread, SuspendThread, THREAD_GET_CONTEXT,
        THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
        THREAD_SYNCHRONIZE, WaitForSingleObject,
    };

    use memdiver::Protection;

    use super::{
        CallFailure, InjectorHandle, KeepableAllocation, OwnedHandle, Process, SysError,
        read_remote_u32, write_checked,
    };
    use crate::trampoline::build_hijack_trampoline;

    pub(super) fn run(
        handle: &InjectorHandle,
        process: &Process,
        pid: u32,
        start: u32,
        argument: u32,
        timeout_ms: u32,
    ) -> Result<u32, CallFailure> {
        let snapshot = unsafe {
            // SAFETY: thread snapshots use zero as the process selector.
            CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
        };
        if snapshot == INVALID_HANDLE_VALUE {
            // SAFETY: no preconditions.
            return Err(CallFailure::new(
                SysError::os("thread_snapshot", unsafe { GetLastError() }),
                false,
            ));
        }
        let snapshot = OwnedHandle(snapshot);
        let mut entry: THREADENTRY32 = unsafe {
            // SAFETY: all-zero initialization plus dwSize is the ToolHelp contract.
            std::mem::zeroed()
        };
        entry.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut available = unsafe {
            // SAFETY: snapshot is live and entry is writable with dwSize set.
            Thread32First(snapshot.raw(), &raw mut entry)
        } != 0;
        if !available {
            // SAFETY: no preconditions.
            return Err(CallFailure::new(
                SysError::os("thread_snapshot", unsafe { GetLastError() }),
                false,
            ));
        }
        let mut candidates = Vec::new();
        while available {
            if entry.th32OwnerProcessID == pid {
                candidates.push(entry.th32ThreadID);
            }
            available = unsafe {
                // SAFETY: same live snapshot and reusable output structure.
                Thread32Next(snapshot.raw(), &raw mut entry)
            } != 0;
        }
        // The initial client thread avoids Wine's internal worker threads, which
        // can already own loader or synchronization locks needed by LoadLibraryW.
        let Some(thread_id) = candidates.into_iter().next() else {
            return Err(CallFailure::new(
                SysError::msg("hijack_no_thread", "the target has no hijackable thread"),
                false,
            ));
        };
        let thread = unsafe {
            // SAFETY: requests context/suspend rights plus the query right
            // GetProcessIdOfThread needs on the selected target thread;
            // handle inheritance is disabled.
            OpenThread(
                THREAD_SUSPEND_RESUME
                    | THREAD_GET_CONTEXT
                    | THREAD_SET_CONTEXT
                    | THREAD_SYNCHRONIZE
                    | THREAD_QUERY_LIMITED_INFORMATION,
                0,
                thread_id,
            )
        };
        if thread.is_null() {
            // SAFETY: no preconditions.
            return Err(CallFailure::new(
                SysError::os("hijack_open_thread", unsafe { GetLastError() }),
                false,
            ));
        }
        let thread = OwnedHandle(thread);
        // A thread id can be recycled between the snapshot and OpenThread:
        // verify the opened thread still belongs to the target before any
        // suspend or context operation. A failed query is not a confirmed
        // mismatch: it keeps its own Win32 error (fail closed either way).
        let owner = unsafe {
            // SAFETY: the thread handle carries THREAD_QUERY_LIMITED_INFORMATION
            // (requested above); zero is returned on failure.
            GetProcessIdOfThread(thread.raw())
        };
        if owner == 0 {
            // SAFETY: no preconditions; captures the failed query's error.
            return Err(CallFailure::new(
                SysError::os("hijack_thread_owner", unsafe { GetLastError() }),
                false,
            ));
        }
        if owner != pid {
            return Err(CallFailure::new(
                SysError::msg(
                    "hijack_target_mismatch",
                    "the selected thread no longer belongs to the target process",
                ),
                false,
            ));
        }
        let previous = unsafe {
            // SAFETY: the thread handle allows suspend/resume.
            SuspendThread(thread.raw())
        };
        if previous == u32::MAX {
            // SAFETY: no preconditions.
            return Err(CallFailure::new(
                SysError::os("hijack_suspend", unsafe { GetLastError() }),
                false,
            ));
        }
        let mut suspended = SuspendedThread {
            thread: thread.raw(),
            resumed: false,
        };
        if previous != 0 {
            return Err(CallFailure::new(
                SysError::msg(
                    "hijack_already_suspended",
                    "the selected thread was already suspended; its suspension count was restored",
                ),
                false,
            ));
        }
        let mut context: CONTEXT = unsafe {
            // SAFETY: all-zero initialization is valid for CONTEXT; ContextFlags
            // then selects the control subset required by GetThreadContext.
            std::mem::zeroed()
        };
        context.ContextFlags = CONTEXT_CONTROL_X86;
        if unsafe {
            // SAFETY: the suspended thread handle allows context reads and
            // context points to a valid structure of the exact expected type.
            GetThreadContext(thread.raw(), &raw mut context)
        } == 0
        {
            // SAFETY: no preconditions.
            return Err(CallFailure::new(
                SysError::os("hijack_get_context", unsafe { GetLastError() }),
                false,
            ));
        }
        let original_eip = context.Eip;
        let allocation = process.allocate(
            0x1000,
            Protection::READ | Protection::WRITE | Protection::EXECUTE,
        );
        let allocation = match allocation {
            Ok(allocation) => KeepableAllocation::new(allocation),
            Err(error) => {
                let message = error.to_string();
                return Err(CallFailure::new(
                    SysError::with_source("hijack_alloc", message, error),
                    false,
                ));
            }
        };
        let mut allocation = allocation;
        let code_address = allocation.base().get() as u32;
        let context_address = code_address + 0x80;
        let trampoline = build_hijack_trampoline(original_eip, context_address)
            .map_err(|error| CallFailure::new(error, false))?;
        let mut remote_context = Vec::new();
        for value in [start, argument, 0, 0] {
            remote_context.extend(value.to_le_bytes());
        }
        write_checked(process, code_address, &trampoline)
            .map_err(|error| CallFailure::new(error, false))?;
        write_checked(process, context_address, &remote_context)
            .map_err(|error| CallFailure::new(error, false))?;
        if let Err(error) =
            handle.flush_instruction_cache(allocation.base().get() as usize, trampoline.len())
        {
            return Err(CallFailure::new(error.recode("hijack_cache_flush"), false));
        }
        context.Eip = code_address;
        if unsafe {
            // SAFETY: the thread remains suspended and context is a valid control
            // subset; only EIP changes. The trampoline restores every register.
            SetThreadContext(thread.raw(), &raw const context)
        } == 0
        {
            // SAFETY: no preconditions.
            return Err(CallFailure::new(
                SysError::os("hijack_set_context", unsafe { GetLastError() }),
                false,
            ));
        }
        if unsafe {
            // SAFETY: resumes exactly the suspension performed above.
            ResumeThread(thread.raw())
        } == u32::MAX
        {
            // SAFETY: no preconditions.
            let resume_error = unsafe { GetLastError() };
            context.Eip = original_eip;
            let restored = unsafe {
                // SAFETY: resume failed, so the thread is still suspended.
                // Restore its original EIP before the guard resumes it.
                SetThreadContext(thread.raw(), &raw const context)
            } != 0;
            if restored {
                // The guard resumes the thread with its original context; the
                // allocations can be freed.
                return Err(CallFailure::new(
                    SysError::os("hijack_resume", resume_error),
                    false,
                ));
            }
            // SAFETY: no preconditions; captures the restore's error.
            let restore_error = unsafe { GetLastError() };
            // The thread may resume into the trampoline at any time: keep the
            // allocation and report the argument in use (the source returned
            // false here — a fail-closed strengthening recorded in the
            // parity list). Both OS codes survive in the message.
            allocation.keep();
            return Err(CallFailure::new(
                SysError::os_msg(
                    "hijack_resume",
                    resume_error,
                    format!(
                        "Win32 error {resume_error} ({resume_error:#x});                          restoring the original context failed with                          Win32 error {restore_error} ({restore_error:#x})"
                    ),
                ),
                true,
            ));
        }
        suspended.resumed = true;
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(u64::from(timeout_ms));
        loop {
            if read_remote_u32(process, context_address + 12).ok() == Some(1) {
                let result = match read_remote_u32(process, context_address + 8) {
                    Ok(result) => result,
                    Err(source) => {
                        allocation.keep();
                        return Err(CallFailure::new(
                            SysError::with_source(
                                "hijack_result",
                                "could not read the hijack result",
                                source,
                            ),
                            true,
                        ));
                    }
                };
                if let Err(error) =
                    confirm_trampoline_returned(thread.raw(), code_address, trampoline.len() as u32)
                {
                    allocation.keep();
                    return Err(CallFailure::new(error, true));
                }
                return Ok(result);
            }
            let state = unsafe {
                // SAFETY: nonblocking poll of a live thread handle.
                WaitForSingleObject(thread.raw(), 0)
            };
            if state == WAIT_OBJECT_0 {
                allocation.keep();
                return Err(CallFailure::new(
                    SysError::msg(
                        "hijack_thread_exited",
                        "the hijacked thread exited before reporting completion",
                    ),
                    true,
                ));
            }
            if std::time::Instant::now() >= deadline {
                allocation.keep();
                return Err(CallFailure::new(
                    SysError::msg(
                        "hijack_timeout",
                        "the hijacked call did not complete; the thread remains resumed and allocations were left in place",
                    ),
                    true,
                ));
            }
            if state == WAIT_TIMEOUT {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            if state != WAIT_OBJECT_0 && state != WAIT_TIMEOUT {
                allocation.keep();
                // SAFETY: no preconditions.
                let error = unsafe { GetLastError() };
                return Err(CallFailure::new(SysError::os("hijack_wait", error), true));
            }
        }
    }

    /// The source's `confirm_trampoline_returned`: waits until the hijacked
    /// thread has left the trampoline before its memory may be freed.
    fn confirm_trampoline_returned(
        thread: windows_sys::Win32::Foundation::HANDLE,
        code: u32,
        code_len: u32,
    ) -> Result<(), SysError> {
        for _ in 0..1_000 {
            if unsafe {
                // SAFETY: the thread handle allows suspension; its previous
                // state is restored by the matching resume below.
                SuspendThread(thread)
            } == u32::MAX
            {
                // SAFETY: no preconditions.
                return Err(SysError::os("hijack_confirm_suspend", unsafe {
                    GetLastError()
                }));
            }
            let mut context: CONTEXT = unsafe {
                // SAFETY: all-zero initialization with the control subset
                // selected below is valid for GetThreadContext.
                std::mem::zeroed()
            };
            context.ContextFlags = CONTEXT_CONTROL_X86;
            let read = unsafe {
                // SAFETY: context is a valid output structure and the suspended
                // thread permits context reads.
                GetThreadContext(thread, &raw mut context)
            };
            let context_error = if read == 0 {
                // SAFETY: no preconditions; captured before anything else can
                // overwrite the thread's last-error value.
                Some(unsafe { GetLastError() })
            } else {
                None
            };
            let eip = context.Eip;
            let resumed = unsafe {
                // SAFETY: restores the thread to its state before this check.
                ResumeThread(thread)
            } != u32::MAX;
            if !resumed {
                // SAFETY: no preconditions.
                let resume_error = unsafe { GetLastError() };
                return Err(match context_error {
                    Some(context_error) => SysError::os_msg(
                        "hijack_confirm_resume",
                        resume_error,
                        format!(
                            "Win32 error {resume_error} ({resume_error:#x}); \
                             reading the thread context failed with \
                             Win32 error {context_error} ({context_error:#x})"
                        ),
                    ),
                    None => SysError::os("hijack_confirm_resume", resume_error),
                });
            }
            if let Some(context_error) = context_error {
                return Err(SysError::os("hijack_confirm_context", context_error));
            }
            let end = code
                .checked_add(code_len)
                .ok_or_else(|| SysError::msg("hijack_confirm", "code range overflow"))?;
            if eip < code || eip >= end {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Err(SysError::msg(
            "hijack_confirm_timeout",
            "the thread did not leave the hijack trampoline; its allocation was retained",
        ))
    }

    /// The source's `SuspendedThread`: resumes the suspension it owns unless
    /// the flow already resumed it.
    struct SuspendedThread {
        thread: windows_sys::Win32::Foundation::HANDLE,
        resumed: bool,
    }

    impl Drop for SuspendedThread {
        fn drop(&mut self) {
            if !self.resumed {
                unsafe {
                    // SAFETY: balances the suspension owned by this guard.
                    ResumeThread(self.thread);
                }
            }
        }
    }
}
