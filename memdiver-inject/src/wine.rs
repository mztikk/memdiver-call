//! Native Linux caller into a 32-bit Windows PE under Wine: the I5 stretch
//! path (design section 7).
//!
//! [`WineInjector`] opens the PE-hosting process through `memdiver` (positional
//! reads and writes via `/proc/<pid>/mem`) and performs every execution step
//! through `memdiver-call`'s Wine 32-bit mechanism ([`RemoteCaller`]): remote
//! allocation, path writes, `LoadLibraryW`, `VirtualProtect`,
//! `FlushInstructionCache`, TLS callbacks and `DllMain`. There is no Windows
//! helper executable and no thread hijacking on this path (design scope:
//! `HijackThread` needs thread-context access memdiver-call does not expose).
//!
//! Every call on this path uses the Microsoft `stdcall` convention (the
//! Win32 entry points and `DllMain` are all `stdcall` on i386) and requires
//! the caller-supplied safe point passed to [`WineInjector::open`]
//! (memdiver-call semantics: without one a call only proceeds when the
//! target's main thread happens to be stopped in 32-bit mode). Automatic
//! safe-point selection does not exist in memdiver-call and is not attempted
//! (GAPS-002).
//!
//! Target-side function addresses are resolved here because memdiver-call's
//! `call_export` is `Unsupported` on the wine32 path: the dependency is
//! loaded with `LoadLibraryW` (the source's flow shape), the module span
//! comes from the PE headers at the returned base (GAPS-007: memdiver's
//! module list cannot see Wine 32-bit PE modules), its in-memory image is
//! parsed with `memdiver-image` ([`ImageLayout::Loaded`]), and forwarded
//! exports are followed the same way. The resolved address must lie inside
//! the remote image span (the source's containment invariant).
//!
//! Import resolution is the design-sanctioned adaptation: instead of the
//! source's local-load + `verify_procedure` pipeline (which needs a Windows
//! loader on the caller side), each import is resolved by remote export
//! resolution against the dependency in the target. Dependencies the target
//! has not loaded yet are loaded with `LoadLibraryW` first, exactly as the
//! source's flow does.
//!
//! This path expresses page protections directly through `VirtualProtect`,
//! so unlike the Windows mechanism it can request `PAGE_WRITECOPY` —
//! GAPS-005 (memdiver's `Protection` cannot express write-without-read)
//! does not bind here.

use memdiver::{Address, Module, Process};
use memdiver_call::{CallAbi, CallOptions, RemoteCaller};
use memdiver_image::{Export, ImageLayout, PeImage};

use crate::error::InjectError;
use crate::mapping::{ImportKind, MappedImage, SectionProtection, section_protection};

/// `GetCurrentProcess()`: the pseudo-handle `FlushInstructionCache` accepts
/// for the calling process (the in-target `VirtualAlloc`/`VirtualProtect`
/// forms take no process handle, DL-010 item 2).
const PSEUDO_PROCESS: u64 = 0xFFFF_FFFF;

/// `MEM_COMMIT | MEM_RESERVE`.
const MEM_COMMIT_RESERVE: u64 = 0x3000;

/// `MEM_RELEASE`.
const MEM_RELEASE: u64 = 0x8000;

/// `DllMain`'s `DLL_PROCESS_ATTACH`.
const DLL_PROCESS_ATTACH: u64 = 1;

/// Maximum forwarded-export hops before the resolution is rejected.
const MAX_FORWARDER_DEPTH: u32 = 8;

/// Upper bound for a remote image read (a module larger than this is
/// rejected instead of being pulled into the caller).
const MAX_REMOTE_IMAGE_BYTES: u64 = 64 * 1024 * 1024;

/// `PAGE_*` constants for the source's seven-case `section_protection` table.
const PAGE_NOACCESS: u64 = 0x01;
const PAGE_READONLY: u64 = 0x02;
const PAGE_READWRITE: u64 = 0x04;
const PAGE_WRITECOPY: u64 = 0x08;
const PAGE_EXECUTE: u64 = 0x10;
const PAGE_EXECUTE_READ: u64 = 0x20;
const PAGE_EXECUTE_READWRITE: u64 = 0x40;

/// The `PAGE_*` value for one [`SectionProtection`] (the source's table).
fn page_protection(protection: SectionProtection) -> u64 {
    match protection {
        SectionProtection::NoAccess => PAGE_NOACCESS,
        SectionProtection::ReadOnly => PAGE_READONLY,
        SectionProtection::ReadWrite => PAGE_READWRITE,
        SectionProtection::WriteCopy => PAGE_WRITECOPY,
        SectionProtection::Execute => PAGE_EXECUTE,
        SectionProtection::ExecuteRead => PAGE_EXECUTE_READ,
        SectionProtection::ExecuteReadWrite => PAGE_EXECUTE_READWRITE,
    }
}

/// Whether an import/dependency name and a module file name refer to the
/// same module: case-insensitive, compared as file names, with a bare name
/// (no extension) matching the file stem ("KERNEL32" matches "kernel32.dll").
fn module_name_matches(wanted: &str, module_name: &str) -> bool {
    let wanted = wanted.rsplit(['/', '\\']).next().unwrap_or(wanted);
    let module_name = module_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(module_name);
    if wanted.eq_ignore_ascii_case(module_name) {
        return true;
    }
    strip_dll(wanted).eq_ignore_ascii_case(strip_dll(module_name))
}

/// Strips a trailing `.dll` for bare-name comparisons.
fn strip_dll(name: &str) -> &str {
    name.strip_suffix(".dll").unwrap_or(name)
}

/// Splits a forwarder string (`DLL.Function` or `DLL.#123`) at the last dot.
fn split_forwarder(forwarder: &str) -> Option<(&str, ForwarderTarget<'_>)> {
    let (module, target) = forwarder.rsplit_once('.')?;
    if module.is_empty() {
        return None;
    }
    if let Some(ordinal) = target.strip_prefix('#') {
        let ordinal: u32 = ordinal.parse().ok()?;
        Some((module, ForwarderTarget::Ordinal(ordinal)))
    } else if target.is_empty() {
        None
    } else {
        Some((module, ForwarderTarget::Named(target)))
    }
}

/// How an export is identified during resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExportTarget<'a> {
    /// By name.
    Named(&'a str),
    /// By ordinal (already biased by the export base).
    Ordinal(u32),
}

/// A best-effort remote allocation freed on drop.
struct RemoteAllocation<'a> {
    injector: &'a WineInjector,
    address: u64,
}

impl RemoteAllocation<'_> {
    /// The allocation's base address.
    fn base(&self) -> u64 {
        self.address
    }
}

impl Drop for RemoteAllocation<'_> {
    fn drop(&mut self) {
        if self.address != 0 {
            // Best effort: the call can fail only when the target is gone.
            let _ = self.injector.call_resolved(
                self.injector
                    .resolve_api("VirtualFree", "manual_image_alloc")
                    .unwrap_or(0),
                &[self.address, 0, MEM_RELEASE],
            );
        }
    }
}

/// A native Linux caller driving a 32-bit Windows PE under Wine.
///
/// See the [module documentation](self) for the mechanism, the required
/// caller-supplied safe point and the design-sanctioned deviations from the
/// Windows-side flows.
pub struct WineInjector {
    caller: RemoteCaller,
    options: CallOptions,
    /// Set while a dependency load is in progress: the load path must not
    /// re-enter itself (resolving `LoadLibraryW` needs `kernel32`, and if
    /// that module is not listed — GAPS-007 — an unguarded load cycle
    /// recursed without bound).
    in_load: std::sync::atomic::AtomicBool,
    /// Parsed export tables by module span, so one remote read serves every
    /// import of a dependency and every API resolution (the source's
    /// `GetProcAddress` is a local lookup per name).
    export_cache: ExportCache,
}

impl std::fmt::Debug for WineInjector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WineInjector")
            .field("pid", &self.caller.process().pid())
            .field("safe_point", &self.options.safe_point())
            .finish()
    }
}

impl WineInjector {
    /// Opens the process hosting a 32-bit Windows PE under Wine.
    ///
    /// `pid` is the Linux PID of the PE-hosting process (not the `wine`
    /// launcher). `safe_point` is the 32-bit instruction address the target's
    /// main thread reaches regularly (memdiver-call semantics).
    ///
    /// # Errors
    ///
    /// Returns [`InjectError`] with code `open_process` when the target
    /// cannot be opened and `unsupported` when the target is not a 32-bit
    /// Windows PE under Wine.
    pub fn open(pid: u32, safe_point: Address) -> Result<Self, InjectError> {
        let caller = RemoteCaller::open_wine(pid).map_err(|error| match &error {
            memdiver_call::Error::Unsupported { .. } => InjectError::Unsupported {
                operation: "open_wine",
                reason: "the target is not a 32-bit Windows PE under Wine",
            },
            _ => InjectError::memory("open_process", error),
        })?;
        let options = CallOptions::new()
            .with_abi(CallAbi::Stdcall)
            .with_safe_point(safe_point);
        Ok(Self {
            caller,
            options,
            in_load: std::sync::atomic::AtomicBool::new(false),
            export_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// The target process (for module scans and reads).
    pub fn process(&self) -> &Process {
        self.caller.process()
    }

    /// Calls `LoadLibraryW` in the target with a Windows-side path and
    /// returns the loaded module's base (`HMODULE`).
    ///
    /// The path is written into the target as a UTF-16 string; the source's
    /// semantics stand: a null return fails with `load_library_failed`.
    ///
    /// # Errors
    ///
    /// Returns [`InjectError`] with code `load_library_failed` when the API
    /// cannot be resolved or the load fails, `remote_alloc`/`remote_write`
    /// for memory-operation failures, and `remote_call` when the call itself
    /// does not complete.
    pub fn load_library(&self, windows_path: &str) -> Result<u64, InjectError> {
        let load_library_w = self.resolve_api("LoadLibraryW", "load_library_failed")?;
        let wide = wide_string(windows_path);
        let allocation = self.remote_alloc(wide.len(), "remote_alloc")?;
        write_checked(
            self.process(),
            Address::new(allocation.base()),
            &wide,
            "remote_write",
            "remote_write_mismatch",
        )?;
        let base = self.call_resolved(load_library_w, &[allocation.base()])?;
        if base == 0 {
            return Err(InjectError::rejected(
                "load_library_failed",
                "LoadLibraryW returned null; the runtime was not loaded",
            ));
        }
        Ok(base)
    }

    /// Manually maps `file` (a PE32 DLL) into the target and runs its TLS
    /// callbacks and `DllMain`, returning the remote base.
    ///
    /// The image is built with the shared [`MappedImage`] core (relocations
    /// applied for the allocated base), imports are resolved by remote export
    /// resolution (loading missing dependencies with `LoadLibraryW` first),
    /// and the source's write-with-read-back and protection discipline is
    /// kept. The TLS setup (`TlsAlloc`, the index write, the callbacks) and
    /// `DllMain` run like the source's entry stub; `DllMain` returning
    /// `FALSE` fails with the source-aligned [`InjectError::Entry`]
    /// (`manual_entry_failed`).
    ///
    /// # Errors
    ///
    /// Returns [`InjectError`] with the source-aligned codes: `manual_pe`
    /// for image rejections, `manual_import` for import resolution,
    /// `manual_image_alloc`, `manual_image_write`/
    /// `manual_write_mismatch`, `manual_header_protect`/
    /// `manual_section_protect`, `manual_cache_flush`, `manual_tls`,
    /// `manual_entry_failed` and `remote_call`; Win32 `FALSE`/null failures
    /// carry the target's `GetLastError` code ([`InjectError::Platform`]).
    /// Failures before the executor phase free the allocation (including
    /// the flush, like the Windows flow); a failure inside the executor
    /// phase (TlsAlloc, callbacks, `DllMain`) keeps the image and its
    /// allocation mapped for inspection ([`InjectError::Entry`]'s contract,
    /// the source's ambiguous-outcome discipline).
    pub fn manual_map(&self, file: &[u8]) -> Result<u64, InjectError> {
        // Validation before the first target allocation, exactly like the
        // Windows flow: the input budget, the full MappedImage rejection set
        // at a validation base (GAPS-003's base-0 pass), and the 32-bit-only
        // scope of this path. `validated.bytes` is `SizeOfImage` of the
        // validated image, so no unvalidated size reaches `VirtualAlloc`.
        if file.len() > crate::mapping::MAX_IMAGE_BYTES {
            return Err(InjectError::ImageTooLarge);
        }
        let validated = MappedImage::new(file, 0)
            .map_err(|error| InjectError::rejected("manual_pe", error.to_string()))?;
        if validated.pe.is_64_bit() {
            return Err(InjectError::Unsupported {
                operation: "manual_map",
                reason: "the Wine stretch path is 32-bit only (design section 7)",
            });
        }
        let allocation = self.remote_alloc(validated.bytes.len(), "manual_image_alloc")?;
        let base = allocation.base();
        let mut image = MappedImage::new(file, base)
            .map_err(|error| InjectError::rejected("manual_pe", error.to_string()))?;

        // TLS setup resolves before the write (the source's order): a
        // malformed TLS directory or an unresolvable `TlsAlloc` is a static
        // `manual_tls` rejection and frees the allocation.
        let tls = image
            .tls()
            .map_err(|error| InjectError::rejected("manual_tls", error.to_string()))?;
        let tls_alloc = if tls.is_some() {
            self.resolve_api("TlsAlloc", "manual_tls")?
        } else {
            0
        };

        // Imports: load missing dependencies, resolve each symbol in the
        // target and patch the IAT slots in the mapped bytes (PE32 slots,
        // the source's 4-byte stride). The dependency's export table is
        // read and parsed once per dependency (the resolver caches it).
        let plan = crate::mapping::import_plan(&image)
            .map_err(|error| InjectError::rejected("manual_import", error.to_string()))?;
        for dependency in &plan {
            // The dependency loads here (exactly as the source's flow loads
            // every dependency before resolving); its span serves every
            // import from it.
            let span = self.module_span(&dependency.dll, "manual_import")?;
            for entry in &dependency.entries {
                let address = match &entry.kind {
                    ImportKind::Named(name) => self.resolve_export_in_span(
                        &dependency.dll,
                        &span,
                        ExportTarget::Named(name),
                        "manual_import",
                        0,
                    )?,
                    ImportKind::Ordinal(ordinal) => self.resolve_export_in_span(
                        &dependency.dll,
                        &span,
                        ExportTarget::Ordinal(*ordinal),
                        "manual_import",
                        0,
                    )?,
                };
                let value = u32::try_from(address).map_err(|_| {
                    InjectError::rejected("manual_import", "import address does not fit PE32")
                })?;
                let slot = entry.iat_offset as usize;
                let end = slot.checked_add(4).ok_or_else(|| {
                    InjectError::rejected("manual_import", "import address table overflow")
                })?;
                image
                    .bytes
                    .get_mut(slot..end)
                    .ok_or_else(|| {
                        InjectError::rejected("manual_import", "import address table overflow")
                    })?
                    .copy_from_slice(&value.to_le_bytes());
            }
        }

        // Write the image and verify it like the source's remote writes
        // (the source's map-write code is `manual_image_write`).
        write_checked(
            self.process(),
            Address::new(base),
            &image.bytes,
            "manual_image_write",
            "manual_write_mismatch",
        )?;

        // Protections: headers read-only, sections per the source's table,
        // each with its own stage code like the source's protect step.
        self.remote_protect(
            base,
            u64::from(image.pe.size_of_headers),
            PAGE_READONLY,
            "manual_header_protect",
        )?;
        for section in &image.pe.sections {
            let size = u64::from(section.loaded_size());
            if size == 0 {
                continue;
            }
            let protection = page_protection(section_protection(section));
            self.remote_protect(
                base + u64::from(section.virtual_address),
                size,
                protection,
                "manual_section_protect",
            )?;
        }

        // The flush is outside the executor (the Windows flow frees the
        // image when the flush fails); the executor phase — TlsAlloc, the
        // index write, the TLS callbacks, `DllMain` — is one unit whose
        // failure outcome is ambiguous, so the image and its allocation are
        // kept for inspection there (InjectError::Entry's contract; the
        // Windows flow keeps both allocations when the executor reports a
        // failure).
        self.flush_image(&image)?;
        let execution = self.run_tls_and_entry(&image, tls, tls_alloc);
        std::mem::forget(allocation);
        execution?;
        Ok(base)
    }

    /// Flushes the target's instruction cache over the mapped image.
    fn flush_image(&self, image: &MappedImage) -> Result<(), InjectError> {
        let flush = self.resolve_api("FlushInstructionCache", "manual_cache_flush")?;
        let flushed = self.call_resolved(
            flush,
            &[PSEUDO_PROCESS, image.base, image.pe.size_of_image as u64],
        )?;
        if flushed == 0 {
            return Err(self.os_error("manual_cache_flush", "FlushInstructionCache returned FALSE"));
        }
        Ok(())
    }

    /// The source's entry stub as direct calls: `TlsAlloc` (the returned
    /// index stored at `AddressOfIndex`), the TLS callbacks, then `DllMain`
    /// (`lpReserved` is 0 here; the source passes the DLL path — recorded
    /// as DL-010 item 5, this API receives no path).
    fn run_tls_and_entry(
        &self,
        image: &MappedImage,
        tls: Option<crate::mapping::TlsInfo>,
        tls_alloc: u64,
    ) -> Result<(), InjectError> {
        if let Some(tls) = tls {
            let index = self.call_resolved(tls_alloc, &[])?;
            if index == u64::from(u32::MAX) {
                return Err(InjectError::rejected("manual_tls", "TlsAlloc failed"));
            }
            self.process()
                .write_value(Address::new(tls.index_address), index as u32)
                .map_err(|source| InjectError::memory("manual_tls", source))?;
            self.run_tls_callbacks(image, tls)?;
        }
        let entry_rva = u64::from(image.pe.entry_point_rva);
        if entry_rva != 0 {
            let entry_address = image.base + entry_rva;
            let result = self.call_resolved(entry_address, &[image.base, DLL_PROCESS_ATTACH, 0])?;
            if result == 0 {
                return Err(InjectError::Entry);
            }
        }
        Ok(())
    }

    /// Runs the mapped image's TLS callbacks (`DllMain` order: callbacks
    /// first).
    fn run_tls_callbacks(
        &self,
        image: &MappedImage,
        tls: crate::mapping::TlsInfo,
    ) -> Result<(), InjectError> {
        let array_offset = tls
            .callbacks
            .checked_sub(image.base)
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or_else(|| {
                InjectError::rejected("manual_tls", "callback array outside the image")
            })?;
        let mut offset = array_offset;
        loop {
            let end = offset.checked_add(4).ok_or_else(|| {
                InjectError::rejected("manual_tls", "callback array outside the image")
            })?;
            let slot = image.bytes.get(offset..end).ok_or_else(|| {
                InjectError::rejected("manual_tls", "callback array outside the image")
            })?;
            let mut callback_bytes = [0_u8; 4];
            callback_bytes.copy_from_slice(slot);
            let callback = u64::from(u32::from_le_bytes(callback_bytes));
            if callback == 0 {
                return Ok(());
            }
            self.call_resolved(callback, &[image.base, DLL_PROCESS_ATTACH, 0])?;
            offset = end;
        }
    }

    /// Resolves a named export of a loaded module to its address in the
    /// target, following forwarded exports through the target (each hop
    /// loads its module and parses its PE headers, GAPS-007/DL-010).
    ///
    /// This is the I5 replacement for `GetProcAddress` (memdiver-call's
    /// `call_export` is `Unsupported` on the wine32 path). The resolved
    /// address must lie inside its remote module (the source's containment
    /// invariant).
    ///
    /// # Errors
    ///
    /// Returns [`InjectError`] with code `manual_import` when the module is
    /// not loaded, the export is missing, the forwarder chain is malformed
    /// or too deep, or the address lies outside the remote module;
    /// `remote_read` when the module image cannot be read.
    pub fn resolve_export(&self, module_name: &str, export_name: &str) -> Result<u64, InjectError> {
        self.resolve_export_in(
            module_name,
            ExportTarget::Named(export_name),
            "manual_import",
        )
    }

    /// The image span of a dependency: loaded with `LoadLibraryW` exactly as
    /// the source's flow loads every dependency, then bounded by the PE
    /// headers at the returned base.
    ///
    /// The span comes from the headers rather than the module list because
    /// memdiver's Linux module enumeration cannot see Wine 32-bit PE modules
    /// (GAPS-007): their sections are mapped anonymously, so no executable
    /// file-backed mapping exists to group. The `LoadLibraryW` base is
    /// authoritative — it is also how api-set names (`api-ms-win-crt-*.dll`)
    /// resolve: the loader maps them onto their real module, and the headers
    /// at the returned base are that module's (the exact analogue of the
    /// source's `GetProcAddress(hModule, ...)` on the returned handle).
    fn module_span(&self, name: &str, code: &'static str) -> Result<ModuleSpan, InjectError> {
        // A listed module short-circuits the load (and breaks the cycle:
        // loading needs `LoadLibraryW`, whose resolution must not load
        // `kernel32` again).
        if let Some(module) = self
            .find_module(name)
            .map_err(|error| InjectError::rejected_with_source(code, error.to_string(), error))?
        {
            return self.span_at(module.base().get(), code);
        }
        // The load path is not re-entrant: a nested load means the resolver
        // itself needs a module that is not listed, which fails cleanly
        // instead of recursing without bound.
        if self.in_load.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return Err(InjectError::rejected(
                code,
                format!("dependency is not loaded: {name}"),
            ));
        }
        let loaded = self.load_library(name).map_err(|error| {
            if error.code() == code {
                error
            } else {
                InjectError::rejected_with_source(code, error.to_string(), error)
            }
        });
        self.in_load
            .store(false, std::sync::atomic::Ordering::Release);
        self.span_at(loaded?, code).map_err(|error| {
            if error.code() == code {
                error
            } else {
                InjectError::rejected_with_source(code, error.to_string(), error)
            }
        })
    }

    /// Finds a listed module by dependency/file name.
    fn find_module(&self, name: &str) -> Result<Option<Module>, InjectError> {
        let modules = self
            .process()
            .modules()
            .map_err(|source| InjectError::memory("module_snapshot", source))?;
        Ok(modules
            .into_iter()
            .find(|module| module_name_matches(name, module.name())))
    }

    /// The image span at `base`, from the PE headers (`SizeOfImage`).
    ///
    /// Reads a fixed 0x400-byte window: a PE whose `e_lfanew` puts the
    /// optional header beyond it is rejected as malformed (DL-010 item 7).
    fn span_at(&self, base: u64, code: &'static str) -> Result<ModuleSpan, InjectError> {
        let mut headers = [0_u8; 0x400];
        self.process()
            .read(Address::new(base), &mut headers)
            .map_err(|source| {
                InjectError::rejected_with_source(code, format!("remote_read: {source}"), source)
            })?;
        let size = pe_size_of_image(&headers)
            .ok_or_else(|| InjectError::rejected(code, "malformed remote PE headers"))?;
        Ok(ModuleSpan { base, size })
    }

    /// Resolves a Win32 API used by this path (`VirtualAlloc`, ...).
    fn resolve_api(&self, name: &str, code: &'static str) -> Result<u64, InjectError> {
        self.resolve_export_in("kernel32.dll", ExportTarget::Named(name), code)
    }

    /// Resolves one export in a loaded module, following forwarded exports
    /// through the target (bounded hops). The resolved address must lie
    /// inside its remote image span (the source's containment check).
    fn resolve_export_in(
        &self,
        module_name: &str,
        target: ExportTarget<'_>,
        code: &'static str,
    ) -> Result<u64, InjectError> {
        self.resolve_export_depth(module_name, target, code, 0)
    }

    fn resolve_export_depth(
        &self,
        module_name: &str,
        target: ExportTarget<'_>,
        code: &'static str,
        depth: u32,
    ) -> Result<u64, InjectError> {
        if depth >= MAX_FORWARDER_DEPTH {
            return Err(InjectError::rejected(
                code,
                "forwarded export chain is too deep",
            ));
        }
        let span = self.module_span(module_name, code)?;
        self.resolve_export_in_span(module_name, &span, target, code, depth)
    }

    /// Resolves one export within a known image span.
    fn resolve_export_in_span(
        &self,
        module_name: &str,
        span: &ModuleSpan,
        target: ExportTarget<'_>,
        code: &'static str,
        depth: u32,
    ) -> Result<u64, InjectError> {
        let exports = self.remote_exports(span, code)?;
        let export = exports
            .iter()
            .find(|export| match target {
                ExportTarget::Named(name) => export.name.as_deref() == Some(name),
                ExportTarget::Ordinal(ordinal) => export.ordinal == ordinal,
            })
            .ok_or_else(|| {
                InjectError::rejected(code, format!("export not found in {module_name}"))
            })?;
        if let Some(forwarder) = &export.forwarder {
            let (forward_module, forward_target) = split_forwarder(forwarder)
                .ok_or_else(|| InjectError::rejected(code, "malformed forwarded export"))?;
            let forward_target = match forward_target {
                ForwarderTarget::Named(name) => ExportTarget::Named(name),
                ForwarderTarget::Ordinal(ordinal) => ExportTarget::Ordinal(ordinal),
            };
            return self.resolve_export_depth(forward_module, forward_target, code, depth + 1);
        }
        if u64::from(export.rva) >= span.size {
            return Err(InjectError::rejected(
                code,
                "resolved export lies outside the remote module",
            ));
        }
        Ok(span.base + u64::from(export.rva))
    }

    /// The parsed export table of a remote module image (cached by span: one
    /// remote read and parse per module, however many names resolve in it).
    fn remote_exports(
        &self,
        span: &ModuleSpan,
        code: &'static str,
    ) -> Result<std::sync::Arc<Vec<Export>>, InjectError> {
        let key = (span.base, span.size);
        {
            let cache = self
                .export_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(exports) = cache.get(&key) {
                return Ok(std::sync::Arc::clone(exports));
            }
        }
        if span.size == 0 || span.size > MAX_REMOTE_IMAGE_BYTES {
            return Err(InjectError::rejected(
                code,
                "remote module image size is out of range",
            ));
        }
        let mut bytes = vec![0_u8; span.size as usize];
        self.process()
            .read(Address::new(span.base), &mut bytes)
            .map_err(|source| InjectError::memory("remote_read", source))?;
        let image = PeImage::parse_with_layout(&bytes, ImageLayout::Loaded)
            .map_err(|error| InjectError::rejected(code, error.to_string()))?;
        let exports = std::sync::Arc::new(
            image
                .exports()
                .map_err(|error| InjectError::rejected(code, error.to_string()))?,
        );
        self.export_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key, std::sync::Arc::clone(&exports));
        Ok(exports)
    }

    /// Allocates remote memory with `VirtualAlloc` (`lpAddress`, `dwSize`,
    /// `flAllocationType`, `flProtect` — unlike `VirtualAllocEx` the in-target
    /// API takes no process handle).
    fn remote_alloc(
        &self,
        size: usize,
        code: &'static str,
    ) -> Result<RemoteAllocation<'_>, InjectError> {
        let virtual_alloc = self.resolve_api("VirtualAlloc", code)?;
        let address = self.call_resolved(
            virtual_alloc,
            &[0, size as u64, MEM_COMMIT_RESERVE, PAGE_READWRITE],
        )?;
        if address == 0 {
            return Err(self.os_error(code, "VirtualAlloc returned null"));
        }
        Ok(RemoteAllocation {
            injector: self,
            address,
        })
    }

    /// Changes page protection with `VirtualProtect` (`lpAddress`, `dwSize`,
    /// `flNewProtect`, `lpflOldProtect` — no process handle). This path can
    /// express `PAGE_WRITECOPY`, GAPS-005 notwithstanding. A `FALSE` return
    /// fails the map closed under `code`, like the source's protect step.
    fn remote_protect(
        &self,
        address: u64,
        size: u64,
        protection: u64,
        code: &'static str,
    ) -> Result<(), InjectError> {
        let virtual_protect = self.resolve_api("VirtualProtect", code)?;
        // The old-protection out parameter: a scratch dword in the target.
        let scratch = self.remote_alloc(4, code)?;
        let ok = self.call_resolved(
            virtual_protect,
            &[address, size, protection, scratch.base()],
        )?;
        if ok == 0 {
            return Err(self.os_error(
                code,
                "VirtualProtect returned FALSE; the protection change failed",
            ));
        }
        Ok(())
    }

    /// Reports a `FALSE`/null Win32 failure with the target's
    /// `GetLastError` code (the source's `last_win32_error` discipline:
    /// errors keep the OS error code and the operation context). Falls back
    /// to a plain rejection when the code cannot be read.
    fn os_error(&self, code: &'static str, message: &str) -> InjectError {
        let os_code = self
            .resolve_api("GetLastError", code)
            .and_then(|function| self.call_resolved(function, &[]));
        match os_code {
            Ok(os_code) if os_code != 0 => InjectError::Platform {
                code,
                os_code: os_code as u32,
            },
            _ => InjectError::rejected(code, message),
        }
    }

    /// Calls a resolved stdcall function in the target with the shared
    /// safe-point options.
    ///
    /// The mechanism returns `EDX:EAX` per the i386 ABI (memdiver-call
    /// semantics); every callee on this path returns a 32-bit value in `EAX`,
    /// so the result is narrowed and the `EDX` residue discarded.
    fn call_resolved(&self, function: u64, args: &[u64]) -> Result<u64, InjectError> {
        if function == 0 {
            return Err(InjectError::rejected(
                "remote_call",
                "function address could not be resolved",
            ));
        }
        self.caller
            .call(Address::new(function), args, &self.options)
            .map(|result| result & 0xFFFF_FFFF)
            .map_err(|error| InjectError::memory("remote_call", error))
    }
}

/// Parsed export tables by module span (one remote read per module).
type ExportCache =
    std::sync::Mutex<std::collections::HashMap<(u64, u64), std::sync::Arc<Vec<Export>>>>;

/// A module image span in the target (base and `SizeOfImage`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ModuleSpan {
    /// The load address.
    base: u64,
    /// `SizeOfImage` from the PE headers.
    size: u64,
}

/// Reads `SizeOfImage` from PE headers in memory (`e_lfanew` + optional
/// header), or `None` when the bytes are not PE headers.
fn pe_size_of_image(headers: &[u8]) -> Option<u64> {
    if headers.get(0..2)? != b"MZ" {
        return None;
    }
    let lfanew = u32::from_le_bytes(headers.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let signature = lfanew.checked_add(4)?;
    let optional = lfanew.checked_add(24)?;
    if headers.get(lfanew..signature)? != b"PE\0\0" {
        return None;
    }
    let magic_end = optional.checked_add(2)?;
    let magic = u16::from_le_bytes(headers.get(optional..magic_end)?.try_into().ok()?);
    if magic != 0x10b {
        return None;
    }
    let size_start = optional.checked_add(56)?;
    let size_end = optional.checked_add(60)?;
    let size = u32::from_le_bytes(headers.get(size_start..size_end)?.try_into().ok()?) as u64;
    Some(size)
}

/// The target form of a forwarded export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForwarderTarget<'a> {
    /// By name.
    Named(&'a str),
    /// By ordinal.
    Ordinal(u32),
}

/// Encodes `value` as a NUL-terminated UTF-16LE string.
fn wide_string(value: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes
}

/// Writes `bytes` at `address` and verifies them by reading them back (the
/// source's write discipline and codes).
fn write_checked(
    process: &Process,
    address: Address,
    bytes: &[u8],
    code: &'static str,
    mismatch_code: &'static str,
) -> Result<(), InjectError> {
    process
        .write(address, bytes)
        .map_err(|source| InjectError::memory(code, source))?;
    let mut read_back = vec![0_u8; bytes.len()];
    if let Err(source) = process.read(address, &mut read_back) {
        return Err(InjectError::rejected_with_source(
            mismatch_code,
            format!("{code}: remote bytes did not read back exactly"),
            source,
        ));
    }
    if read_back != bytes {
        return Err(InjectError::rejected(
            mismatch_code,
            format!("{code}: remote bytes did not read back exactly"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_names_match_by_file_name_and_bare_stem() {
        assert!(module_name_matches("KERNEL32.dll", "kernel32.dll"));
        assert!(module_name_matches("KERNEL32", "kernel32.dll"));
        assert!(module_name_matches("kernel32.dll", "KERNEL32"));
        assert!(!module_name_matches("KERNEL32", "ntdll.dll"));
        assert!(!module_name_matches("kernel32.dll", "kernel32stub.dll"));
    }

    #[test]
    fn forwarder_strings_split_at_the_last_dot() {
        assert_eq!(
            split_forwarder("KERNEL32.Sleep"),
            Some(("KERNEL32", ForwarderTarget::Named("Sleep")))
        );
        assert_eq!(
            split_forwarder("api-ms-win-crt-runtime-l1-1-0.dll.#123"),
            Some((
                "api-ms-win-crt-runtime-l1-1-0.dll",
                ForwarderTarget::Ordinal(123)
            ))
        );
        assert_eq!(split_forwarder("KERNEL32."), None);
        assert_eq!(split_forwarder(".Sleep"), None);
        assert_eq!(split_forwarder("KERNEL32.#x"), None);
    }

    #[test]
    fn pe_size_of_image_reads_the_optional_header() {
        let mut headers = vec![0_u8; 0x200];
        headers[0..2].copy_from_slice(b"MZ");
        headers[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        headers[0x80..0x84].copy_from_slice(b"PE\0\0");
        let optional = 0x80 + 24;
        headers[optional..optional + 2].copy_from_slice(&0x10b_u16.to_le_bytes());
        headers[optional + 56..optional + 60].copy_from_slice(&0x1f000_u32.to_le_bytes());
        assert_eq!(pe_size_of_image(&headers), Some(0x1f000));
    }

    #[test]
    fn pe_size_of_image_rejects_malformed_headers() {
        assert_eq!(pe_size_of_image(&[]), None);
        assert_eq!(pe_size_of_image(&[0_u8; 8]), None);
        let mut headers = vec![0_u8; 0x200];
        headers[0..2].copy_from_slice(b"MZ");
        headers[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        // Not a PE signature.
        assert_eq!(pe_size_of_image(&headers), None);
        headers[0x80..0x84].copy_from_slice(b"PE\0\0");
        let optional = 0x80 + 24;
        // PE32+ magic is out of scope for this path's parser.
        headers[optional..optional + 2].copy_from_slice(&0x20b_u16.to_le_bytes());
        assert_eq!(pe_size_of_image(&headers), None);
        // A wild e_lfanew stays inside the parser's failure path.
        headers[0x3c..0x40].copy_from_slice(&0xffff_fff0_u32.to_le_bytes());
        assert_eq!(pe_size_of_image(&headers), None);
    }

    #[test]
    fn wide_strings_are_nul_terminated_utf16_le() {
        assert_eq!(wide_string("Ab"), vec![0x41, 0x00, 0x62, 0x00, 0x00, 0x00]);
        assert_eq!(wide_string(""), vec![0x00, 0x00]);
    }

    #[test]
    fn page_protection_matches_the_source_table() {
        assert_eq!(page_protection(SectionProtection::NoAccess), PAGE_NOACCESS);
        assert_eq!(page_protection(SectionProtection::ReadOnly), PAGE_READONLY);
        assert_eq!(
            page_protection(SectionProtection::ReadWrite),
            PAGE_READWRITE
        );
        assert_eq!(
            page_protection(SectionProtection::WriteCopy),
            PAGE_WRITECOPY
        );
        assert_eq!(page_protection(SectionProtection::Execute), PAGE_EXECUTE);
        assert_eq!(
            page_protection(SectionProtection::ExecuteRead),
            PAGE_EXECUTE_READ
        );
        assert_eq!(
            page_protection(SectionProtection::ExecuteReadWrite),
            PAGE_EXECUTE_READWRITE
        );
    }
}
