//! Injection orchestration (the source's `win.rs` + `manual_map.rs` remote
//! half), on top of memdiver memory and `memdiver-inject-sys` thread control.
//!
//! Pre-check order, cleanup discipline (`keep`-on-ambiguity), stage codes and
//! failure messages follow the source exactly (`reports/inj-i1-design/parity.md`
//! sections 2 and 4.5). The mechanism flows run only when compiled for
//! Windows; other hosts get `Unsupported` before touching anything.

use std::path::Path;

#[cfg(windows)]
use memdiver::PointerWidth;
use memdiver::Process;

#[cfg(windows)]
use crate::error::ExecutionError;
use crate::error::InjectError;
use crate::options::{Execution, InjectOptions, Method};

/// Successful injection outcome (the source's `Report` success shape).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectReport {
    /// The target process id.
    pub target_pid: u32,
    /// The remote module base for `Injected`, `None` for `AlreadyLoaded`
    /// (the shim renders JSON `null` like the source's `Report::module`).
    pub module: Option<u64>,
    /// What happened.
    pub status: InjectStatus,
}

/// The outcome status (the source's `status` field values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InjectStatus {
    /// The DLL became resident (`injected`).
    Injected {
        /// The method that loaded it.
        method: Method,
        /// The execution method that ran it.
        execution: Execution,
    },
    /// The DLL was already loaded (`already_loaded`).
    AlreadyLoaded,
}

/// A DLL the caller explicitly declares trusted code for BOTH processes.
///
/// Injection executes the DLL inside the target process. Manual-map
/// resolution additionally loads every dependency of the DLL into the
/// **injector's own process** with `LoadLibraryW` (the source's
/// import-resolution strategy), which runs each dependency's `DllMain`
/// native code in the caller's address space. `unsafe fn` cannot express
/// this in a `#![forbid(unsafe_code)]` crate, so [`Injector::inject`] takes
/// this marker.
///
/// The declaration is NOT validation: the crate never inspects what the DLL
/// or its dependencies do, and dependency names come from the input PE and
/// resolve through the standard loader search order. Constructing this type
/// affirms two things: (1) the DLL and every dependency it may load are
/// trusted code in both processes, and (2) the caller controls the
/// dependency-resolution context (the files and search order the loader will
/// see) before enabling in-process loads. Do not construct it for DLLs whose
/// dependency closure you do not control.
#[derive(Clone, Copy, Debug)]
pub struct TrustedDll<'a> {
    path: &'a Path,
}

impl<'a> TrustedDll<'a> {
    /// Declares `path` trusted code for the injector and the target process.
    #[must_use]
    pub const fn trusted(path: &'a Path) -> Self {
        Self { path }
    }

    /// The declared path.
    #[must_use]
    pub const fn path(&self) -> &'a Path {
        self.path
    }
}

/// A pinned target process for injection.
#[derive(Debug)]
pub struct Injector {
    process: Process,
}

impl Injector {
    /// Opens the target process (writable `memdiver::Process`).
    ///
    /// # Errors
    ///
    /// Returns `open_process` when the process cannot be opened.
    pub fn open(pid: u32) -> Result<Self, InjectError> {
        let process =
            Process::open(pid).map_err(|source| InjectError::memory("open_process", source))?;
        Ok(Self { process })
    }

    /// Adopts an existing writable `memdiver::Process`.
    ///
    /// # Errors
    ///
    /// Rejects read-only handles before any OS call.
    pub fn new(process: Process) -> Result<Self, InjectError> {
        if !process.is_writable() {
            return Err(InjectError::rejected(
                "open_process",
                "the process handle is read-only; reopen it with memdiver::Process::open",
            ));
        }
        Ok(Self { process })
    }

    /// The underlying memory handle.
    #[must_use]
    pub fn process(&self) -> &Process {
        &self.process
    }

    /// Injects `dll` into the target (the source's `inject_inner` order:
    /// module scan, `mapping_exists`, method dispatch).
    ///
    /// The [`TrustedDll`] marker requires the caller's explicit trust
    /// declaration for the boundary: the DLL runs in the target, and
    /// manual-map resolution runs every dependency's `DllMain` in this
    /// process. The declaration is not validation (see [`TrustedDll`]).
    ///
    /// # Errors
    ///
    /// Every rejection and failure of the source (parity sections 2-4).
    /// On non-Windows hosts returns `Unsupported` without touching anything.
    pub fn inject(
        &self,
        dll: TrustedDll<'_>,
        method: Method,
        execution: Execution,
        options: &InjectOptions,
    ) -> Result<InjectReport, InjectError> {
        #[cfg(windows)]
        {
            self.inject_windows(dll.path(), method, execution, options)
        }
        #[cfg(not(windows))]
        {
            let _ = (dll, method, execution, options);
            Err(InjectError::Unsupported {
                operation: "inject",
                reason: "DLL injection requires a Windows target",
            })
        }
    }

    /// Whether a module that is the same file as `dll` is loaded (the
    /// source's `already_loaded` check).
    ///
    /// # Errors
    ///
    /// Returns `module_snapshot` when the module list cannot be read, or
    /// `Unsupported` on non-Windows hosts.
    pub fn is_loaded(&self, dll: &Path) -> Result<bool, InjectError> {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;

            let modules = self
                .process
                .modules()
                .map_err(|source| InjectError::memory("module_snapshot", source))?;
            let requested: Vec<u16> = dll.as_os_str().encode_wide().collect();
            Ok(modules.iter().any(|module| {
                let module_wide: Vec<u16> = module.path().as_os_str().encode_wide().collect();
                same_file(&module_wide, &requested)
            }))
        }
        #[cfg(not(windows))]
        {
            let _ = dll;
            Err(InjectError::Unsupported {
                operation: "is_loaded",
                reason: "module file identity requires a Windows target",
            })
        }
    }

    /// Whether an earlier manual map of this image is present (the source's
    /// `manual_map::mapping_exists`).
    ///
    /// # Errors
    ///
    /// File/parse errors of `dll`, `module_snapshot` on enumeration failure,
    /// or `Unsupported` on non-Windows hosts.
    pub fn mapping_exists(&self, dll: &Path) -> Result<bool, InjectError> {
        #[cfg(windows)]
        {
            crate::flow::mapping_exists::run(self.process(), dll)
        }
        #[cfg(not(windows))]
        {
            let _ = dll;
            Err(InjectError::Unsupported {
                operation: "mapping_exists",
                reason: "the mapping scan requires a Windows target",
            })
        }
    }
}

/// The target's pointer width as a boolean (memdiver's probe is fallible;
/// failures surface as `process_width` instead of panicking).
#[cfg(windows)]
pub(crate) fn is_bits64(process: &Process) -> Result<bool, InjectError> {
    process
        .pointer_width()
        .map(|width| width == PointerWidth::Bits64)
        .map_err(|source| InjectError::memory("process_width", source))
}

/// Normalised-path comparison (the source's `same_path`).
#[must_use]
pub fn same_path(left: &str, right: &str) -> bool {
    memdiver_inject_sys::normalize_path(left) == memdiver_inject_sys::normalize_path(right)
}

/// File comparison (the source's `same_file`): normalised native wide paths
/// first, then `GetFileInformationByHandle` identity. Lossy display strings
/// are never evidence of identity — distinct native paths can collapse in
/// them.
#[cfg(windows)]
pub(crate) fn same_file(left: &[u16], right: &[u16]) -> bool {
    if memdiver_inject_sys::normalize_wide(left) == memdiver_inject_sys::normalize_wide(right) {
        return true;
    }
    let (Ok(left), Ok(right)) = (file_identity_of(left), file_identity_of(right)) else {
        return false;
    };
    left == right
}

#[cfg(windows)]
fn file_identity_of(
    path: &[u16],
) -> Result<memdiver_inject_sys::FileIdentity, memdiver_inject_sys::SysError> {
    memdiver_inject_sys::file_identity(path)
}

/// File identity only, with no lexical shortcut: the execution-boundary
/// check (`establish_remote_entry`, the refreshed import cache). Normalised
/// equality is not proof of identity — in a case-sensitive directory two
/// distinct files can differ only by case.
#[cfg(windows)]
pub(crate) fn same_file_identity(left: &[u16], right: &[u16]) -> bool {
    let (Ok(left), Ok(right)) = (file_identity_of(left), file_identity_of(right)) else {
        return false;
    };
    left == right
}

/// The final path component of normalised wide units (the dependency
/// bare-name fallback).
#[cfg(windows)]
fn wide_basename(units: &[u16]) -> Vec<u16> {
    let normalized = memdiver_inject_sys::normalize_wide(units);
    normalized
        .iter()
        .rposition(|unit| *unit == b'\\' as u16)
        .map_or_else(|| normalized.clone(), |at| normalized[at + 1..].to_vec())
}

#[cfg(windows)]
pub(crate) trait RemoteCall {
    /// Runs one remote call `start(argument)` and returns its u32 exit code
    /// (the source's `RemoteCall` trait). Full-width addresses on x64; the
    /// DWORD truncation applies only to the returned exit code.
    fn call(&mut self, start: u64, argument: u64) -> Result<u32, memdiver_inject_sys::CallFailure>;
}

#[cfg(windows)]
pub(crate) struct RemoteExecutor<'p> {
    handle: memdiver_inject_sys::InjectorHandle,
    process: &'p Process,
    pid: u32,
    method: Execution,
    timeout_ms: u32,
}

#[cfg(windows)]
impl<'p> RemoteExecutor<'p> {
    pub(crate) fn new(
        process: &'p Process,
        pid: u32,
        method: Execution,
        timeout_ms: u32,
    ) -> Result<Self, InjectError> {
        let handle = memdiver_inject_sys::InjectorHandle::open(pid).map_err(|error| {
            InjectError::Platform {
                code: error.code,
                os_code: error.os_code,
            }
        })?;
        Ok(Self {
            handle,
            process,
            pid,
            method,
            timeout_ms,
        })
    }

    pub(crate) fn handle(&self) -> &memdiver_inject_sys::InjectorHandle {
        &self.handle
    }
}

#[cfg(windows)]
impl RemoteCall for RemoteExecutor<'_> {
    fn call(&mut self, start: u64, argument: u64) -> Result<u32, memdiver_inject_sys::CallFailure> {
        match self.method {
            Execution::RemoteThread => self.handle.remote_thread(start, argument, self.timeout_ms),
            Execution::HijackThread => {
                self.handle
                    .hijack_thread(self.process, self.pid, start, argument, self.timeout_ms)
            }
        }
    }
}

/// A remote allocation that can be deliberately kept (the source's
/// `RemoteAllocation`/`ExecutionAllocation` guards): dropping frees it,
/// `keep` leaks it on purpose when a remote thread may still be executing.
#[cfg(windows)]
pub(crate) struct KeepableAllocation<'p>(memdiver_inject_sys::KeepableAllocation<'p>);

#[cfg(windows)]
impl<'p> KeepableAllocation<'p> {
    pub(crate) fn new(allocation: memdiver::Allocation<'p>) -> Self {
        Self(memdiver_inject_sys::KeepableAllocation::new(allocation))
    }

    pub(crate) fn base(&self) -> memdiver::Address {
        self.0.base()
    }

    pub(crate) fn keep(&mut self) {
        self.0.keep();
    }
}

/// The source's `remote_load_library`: writes the path into the target, runs
/// `LoadLibraryW` through the executor and frees the path. On x64 the module
/// base comes from the module lookup (the exit-code DWORD is truncated; the
/// verified lookup is authoritative — design section 3).
#[cfg(windows)]
pub(crate) fn remote_load_library(
    process: &Process,
    executor: &mut dyn RemoteCall,
    load_library: u64,
    path_wide: &[u16],
    dependency: bool,
) -> Result<u64, InjectError> {
    use memdiver::Protection;

    // The loader receives exactly the declared units; an embedded NUL would
    // silently truncate the path it sees (additive fail-closed rejection).
    if path_wide.contains(&0) {
        return Err(InjectError::rejected(
            "path_invalid",
            "the DLL path contains an embedded NUL",
        ));
    }
    let mut remote_path: Vec<u16> = path_wide.to_vec();
    remote_path.push(0);
    let byte_len = remote_path
        .len()
        .checked_mul(size_of::<u16>())
        .ok_or_else(|| InjectError::rejected("path_too_long", "the DLL path size overflowed"))?;
    let expected: Vec<u8> = remote_path
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let allocation = process
        .allocate(byte_len, Protection::READ | Protection::WRITE)
        .map_err(|source| InjectError::memory("remote_alloc", source))?;
    let mut allocation = KeepableAllocation::new(allocation);
    let remote = allocation.base();
    process
        .write(remote, &expected)
        .map_err(|source| InjectError::memory("remote_write", source))?;
    let mut read_back = vec![0_u8; byte_len];
    // The source reports read failures and mismatches with the same code and
    // message; the cause stays in the source chain (composite failures keep
    // both causes).
    if let Err(source) = process.read(remote, &mut read_back) {
        return Err(InjectError::rejected_with_source(
            "remote_write_mismatch",
            "the remote DLL path did not read back exactly",
            source,
        ));
    }
    if read_back != expected {
        return Err(InjectError::rejected(
            "remote_write_mismatch",
            "the remote DLL path did not read back exactly",
        ));
    }
    let exit_code = match executor.call(load_library, remote.get()) {
        Ok(exit_code) => exit_code,
        Err(failure) => {
            if !failure.argument_in_use {
                drop(allocation);
            } else {
                allocation.keep();
            }
            let message = failure.error.message().to_owned();
            return Err(InjectError::Execution(ExecutionError::with_source(
                failure.error.code,
                message,
                failure.argument_in_use,
                failure.argument_in_use,
                failure.error,
            )));
        }
    };
    drop(allocation);
    let bits64 = is_bits64(process)?;
    // On PE32 the exit code is complete and the source ran no lookup here;
    // on x64 the lookup is authoritative (dependency loads match bare names).
    let lookup = if bits64 {
        find_loaded_module(process, path_wide, dependency)
    } else {
        Ok(None)
    };
    load_library_outcome(bits64, u64::from(exit_code), lookup, dependency)
}

/// Establishes the target entry-point invariant for a caller-supplied start
/// address (DL-008): the address must lie inside the same module file, at
/// the same base, in the target as in the injector (the manual-map stub is
/// established by construction instead). Fails closed otherwise.
#[cfg(windows)]
pub(crate) fn establish_remote_entry(process: &Process, entry: u64) -> Result<(), InjectError> {
    use std::os::windows::ffi::OsStrExt;

    fn unestablished(where_: &'static str) -> InjectError {
        InjectError::Unsupported {
            operation: "inject",
            reason: where_,
        }
    }

    let local = memdiver_inject_sys::module_from_address(entry as usize).map_err(|_| {
        unestablished("the target entry point could not be established in the injector")
    })?;
    let local_path = memdiver_inject_sys::module_file_name(local).map_err(|_| {
        unestablished("the target entry point could not be established in the injector")
    })?;
    let local_base = local.raw() as u64;
    let modules = process
        .modules()
        .map_err(|source| InjectError::memory("module_snapshot", source))?;
    for module in &modules {
        let module_wide: Vec<u16> = module.path().as_os_str().encode_wide().collect();
        let base = module.base().get();
        if same_file_identity(&module_wide, &local_path)
            && base == local_base
            && (base..base + module.size()).contains(&entry)
        {
            return Ok(());
        }
    }
    Err(unestablished(
        "the target entry point could not be established in the target",
    ))
}

/// The design section 3 failure matrix, as a pure function so the x64
/// report behaviour is regression-tested on the host.
#[cfg(any(windows, test))]
///
/// On PE32 the exit code is the complete `HMODULE` (the source's exact
/// semantics); on x64 the DWORD is truncated, so the verified module lookup
/// is authoritative and the source's zero-DWORD failure semantics are the
/// fallback.
fn load_library_outcome(
    bits64: bool,
    exit_code: u64,
    lookup: Result<Option<u64>, InjectError>,
    dependency: bool,
) -> Result<u64, InjectError> {
    if !bits64 {
        // The source's PE32 semantics: the exit code decides; no lookup ran.
        let _ = lookup;
        return if exit_code == 0 {
            Err(InjectError::rejected(
                "load_library_failed",
                "LoadLibraryW returned null; the runtime was not loaded",
            ))
        } else {
            Ok(exit_code)
        };
    }
    if dependency {
        // Dependency loads keep the source's exit-code semantics: the name
        // can be an api-set alias whose real module cannot be looked up by
        // that name. The lookup only rescues a truncated zero exit code.
        return match lookup {
            Ok(Some(base)) if exit_code == 0 => Ok(base),
            Err(cause) if exit_code == 0 => Err(InjectError::rejected_with_source(
                "load_library_failed",
                "LoadLibraryW returned null; the runtime was not loaded",
                cause,
            )),
            _ => {
                if exit_code == 0 {
                    Err(InjectError::rejected(
                        "load_library_failed",
                        "LoadLibraryW returned null; the runtime was not loaded",
                    ))
                } else {
                    Ok(exit_code)
                }
            }
        };
    }
    match lookup {
        Ok(Some(base)) => Ok(base),
        Ok(None) => {
            if exit_code == 0 {
                Err(InjectError::rejected(
                    "load_library_failed",
                    "LoadLibraryW returned null; the runtime was not loaded",
                ))
            } else {
                Err(InjectError::rejected(
                    "load_library_failed",
                    "the loader reported success but the module could not be located",
                ))
            }
        }
        Err(cause) => {
            // A failed lookup is indistinguishable from a failed load: the
            // specified message stays, the lookup cause stays in the chain.
            let reason = if exit_code == 0 {
                "LoadLibraryW returned null; the runtime was not loaded"
            } else {
                "the loader reported success but the module could not be located"
            };
            Err(InjectError::rejected_with_source(
                "load_library_failed",
                reason,
                cause,
            ))
        }
    }
}

/// Finds the module `path_wide` resolved to in the target (full native path
/// identity; dependency loads additionally match bare names by file name).
/// The top-level DLL never falls back to name matching — a same-named file
/// in another directory must not be reported as verified. Comparisons use
/// the native wide form, never lossy display strings.
#[cfg(windows)]
fn find_loaded_module(
    process: &Process,
    path_wide: &[u16],
    allow_name_fallback: bool,
) -> Result<Option<u64>, InjectError> {
    use std::os::windows::ffi::OsStrExt;

    let modules = process
        .modules()
        .map_err(|source| InjectError::memory("module_snapshot", source))?;
    let bare = allow_name_fallback
        && !path_wide.contains(&u16::from(b'\\'))
        && !path_wide.contains(&u16::from(b'/'));
    let requested_name = wide_basename(path_wide);
    for module in &modules {
        let module_wide: Vec<u16> = module.path().as_os_str().encode_wide().collect();
        if same_file(&module_wide, path_wide) {
            return Ok(Some(module.base().get()));
        }
        if bare && wide_basename(&module_wide) == requested_name {
            return Ok(Some(module.base().get()));
        }
    }
    Ok(None)
}

/// The module-base formatting of the source's report (`0x%08x` on PE32,
/// `0x{base:016x}` on PE32+).
#[must_use]
pub fn format_module_base(base: u64, bits64: bool) -> String {
    if bits64 {
        format!("0x{base:016x}")
    } else {
        format!("0x{base:08x}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_path_follows_the_source_rules() {
        assert!(same_path(r"Z:\Games\WoW/Wow.exe", r"z:\games\wow\wow.exe"));
        assert!(!same_path(r"Z:\Games\Wow.exe", r"Z:\Games\Wow2.exe"));
    }

    #[test]
    fn x64_matrix_lets_the_verified_lookup_win() {
        // zero DWORD + successful lookup -> Injected with the verified base.
        assert_eq!(
            load_library_outcome(true, 0, Ok(Some(0x7ff0_0000_0000)), false).expect("verified"),
            0x7ff0_0000_0000
        );
        // nonzero DWORD + successful lookup -> verified base, not the DWORD.
        assert_eq!(
            load_library_outcome(true, 0x1234, Ok(Some(0x7ff0_0000_0000)), false)
                .expect("verified"),
            0x7ff0_0000_0000
        );
        // Dependencies keep the source's exit-code semantics (api-set names
        // cannot be looked up under their alias).
        assert_eq!(
            load_library_outcome(true, 0x1234, Ok(None), true).expect("dep"),
            0x1234
        );
        // A truncated zero exit code is rescued by the lookup.
        assert_eq!(
            load_library_outcome(true, 0, Ok(Some(0x7ff0_0000_0000)), true).expect("dep"),
            0x7ff0_0000_0000
        );
    }

    #[test]
    fn x64_matrix_falls_back_to_the_source_semantics() {
        // zero DWORD + failed lookup -> the preserved message.
        let error = load_library_outcome(true, 0, Ok(None), false).expect_err("zero");
        assert_eq!(error.code(), "load_library_failed");
        assert_eq!(
            error.to_string(),
            "LoadLibraryW returned null; the runtime was not loaded"
        );
        // nonzero DWORD + failed lookup -> the extended message.
        let error = load_library_outcome(true, 0x1234, Ok(None), false).expect_err("not found");
        assert_eq!(
            error.to_string(),
            "the loader reported success but the module could not be located"
        );
        // A failed lookup keeps its cause under the specified message, for
        // both DWORD values.
        let error = load_library_outcome(
            true,
            0,
            Err(InjectError::rejected(
                "module_snapshot",
                "enumeration broke",
            )),
            false,
        )
        .expect_err("lookup failed");
        assert_eq!(error.code(), "load_library_failed");
        assert_eq!(
            error.to_string(),
            "LoadLibraryW returned null; the runtime was not loaded"
        );
        assert!(std::error::Error::source(&error).is_some());
        let error = load_library_outcome(
            true,
            0x1234,
            Err(InjectError::rejected(
                "module_snapshot",
                "enumeration broke",
            )),
            false,
        )
        .expect_err("lookup failed");
        assert_eq!(error.code(), "load_library_failed");
        assert_eq!(
            error.to_string(),
            "the loader reported success but the module could not be located"
        );
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn dependency_zero_exit_with_a_failed_lookup_keeps_the_cause() {
        let error = load_library_outcome(
            true,
            0,
            Err(InjectError::rejected(
                "module_snapshot",
                "enumeration broke",
            )),
            true,
        )
        .expect_err("lookup failed");
        assert_eq!(error.code(), "load_library_failed");
        assert_eq!(
            error.to_string(),
            "LoadLibraryW returned null; the runtime was not loaded"
        );
        assert!(
            std::error::Error::source(&error).is_some(),
            "the lookup cause must stay in the source chain"
        );
    }

    #[test]
    fn dependency_zero_exit_without_a_match_fails_with_the_source_semantics() {
        let error = load_library_outcome(true, 0, Ok(None), true).expect_err("zero");
        assert_eq!(error.code(), "load_library_failed");
        assert_eq!(
            error.to_string(),
            "LoadLibraryW returned null; the runtime was not loaded"
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn dependency_nonzero_exit_succeeds_despite_a_failed_lookup() {
        // The source's exit-code semantics: a nonzero exit code is the
        // complete HMODULE and wins even when the lookup fails (api-set
        // dependency names cannot be looked up under their alias).
        assert_eq!(
            load_library_outcome(
                true,
                0x1234,
                Err(InjectError::rejected(
                    "module_snapshot",
                    "enumeration broke",
                )),
                true,
            )
            .expect("exit code is the HMODULE"),
            0x1234
        );
    }

    #[test]
    fn pe32_matrix_keeps_the_source_semantics() {
        assert_eq!(
            load_library_outcome(false, 0x1000, Ok(None), false).expect("base"),
            0x1000
        );
        let error = load_library_outcome(false, 0, Ok(None), false).expect_err("zero");
        assert_eq!(
            error.to_string(),
            "LoadLibraryW returned null; the runtime was not loaded"
        );
    }

    #[test]
    fn module_base_formatting_matches_the_reports() {
        assert_eq!(format_module_base(0x1234, false), "0x00001234");
        assert_eq!(format_module_base(0x1234, true), "0x0000000000001234");
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_hosts_fail_closed() {
        let injector = Injector {
            process: Process::open(std::process::id()).expect("own process"),
        };
        let error = injector
            .inject(
                TrustedDll::trusted(Path::new("x.dll")),
                Method::LoadLibrary,
                Execution::RemoteThread,
                &InjectOptions::new(),
            )
            .expect_err("must reject");
        assert!(matches!(error, InjectError::Unsupported { .. }));
        assert!(injector.is_loaded(Path::new("x.dll")).is_err());
        assert!(injector.mapping_exists(Path::new("x.dll")).is_err());
    }

    #[test]
    fn read_only_processes_are_rejected() {
        let process = Process::open_readonly(std::process::id()).expect("own process");
        let error = Injector::new(process).expect_err("read-only");
        assert_eq!(error.code(), "open_process");
    }

    #[test]
    fn open_failures_carry_the_open_process_code() {
        let error = Injector::open(u32::MAX - 1).expect_err("no such process");
        assert_eq!(error.code(), "open_process");
    }
}
