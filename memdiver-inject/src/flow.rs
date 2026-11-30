//! Windows injection flows: the source's `inject_inner` dispatch and the
//! `manual_map::remote::inject` half, over memdiver memory and
//! `memdiver-inject-sys` thread control.

use std::ffi::CString;
use std::path::Path;

use memdiver::{Address, Process, Protection};

use crate::entry::{build_entry_stub, build_entry_stub_x64};
use crate::error::{BothCauses, ExecutionError, InjectError};
use crate::imports::ImportResolver;
use crate::inject::{
    InjectReport, InjectStatus, Injector, KeepableAllocation, RemoteCall, RemoteExecutor,
    is_bits64, remote_load_library,
};
use crate::mapping::{ImageInfo, MappedImage, SectionProtection, section_protection};
use crate::options::{Execution, InjectOptions, ManualMapOptions, Method};

impl Injector {
    pub(crate) fn inject_windows(
        &self,
        dll: &Path,
        method: Method,
        execution: Execution,
        options: &InjectOptions,
    ) -> Result<InjectReport, InjectError> {
        let pid = self.process().pid();
        // The loader and the entry stub receive the native wide path
        // losslessly; `requested` is only the string form for x64 module
        // matching and the report. Validated FIRST: an embedded NUL would
        // make the loader and the identity checks see a different path than
        // the one declared trusted.
        use std::os::windows::ffi::OsStrExt;
        let path_wide: Vec<u16> = dll.as_os_str().encode_wide().collect();
        if path_wide.contains(&0) {
            return Err(InjectError::rejected(
                "path_invalid",
                "the DLL path contains an embedded NUL",
            ));
        }
        // DL-004: hijacking is i686-only for both the build (the trampoline
        // is i686 machine code) and the target (a 64-bit target has no
        // i686 thread context to redirect). The target width query is the
        // only read before this rejection.
        let bits64 = is_bits64(self.process())?;
        if execution == Execution::HijackThread && (!cfg!(target_arch = "x86") || bits64) {
            return Err(InjectError::Unsupported {
                operation: "hijack-thread",
                reason: "thread hijacking is i686-only (DL-004); use remote-thread on x64",
            });
        }
        // The injector's machine architecture must match the target: the
        // LoadLibraryW address is resolved in the injector and the entry
        // stubs are build-specific machine code. Pointer width alone is not
        // enough (AMD64 vs ARM64); the machine is read from the target's
        // main module PE header and anything unestablished fails closed
        // (additive rejection, DL-008).
        if !matches!(
            (build_machine(), target_machine(self.process())?),
            (MachineKind::I386, MachineKind::I386) | (MachineKind::Amd64, MachineKind::Amd64)
        ) {
            return Err(InjectError::Unsupported {
                operation: "inject",
                reason: "the injector architecture must match the target process",
            });
        }
        // The source's pre-check order: module scan, then mapping scan.
        if self.is_loaded(dll)? || Injector::mapping_exists(self, dll)? {
            return Ok(InjectReport {
                target_pid: pid,
                module: None,
                status: InjectStatus::AlreadyLoaded,
            });
        }
        let load_library = memdiver_inject_sys::load_library_w_address().map_err(|error| {
            InjectError::Platform {
                code: error.code,
                os_code: error.os_code,
            }
        })?;
        // Every remote-thread start address must be established in the
        // target: the LoadLibrary method runs the injector's LoadLibraryW
        // directly, and manual-map dependency loads run the same address
        // through the import resolver (the generated stub itself is
        // established by construction).
        crate::inject::establish_remote_entry(self.process(), load_library as u64)?;
        // Clamp to a finite wait: u32::MAX would be INFINITE for
        // WaitForSingleObject while the hijack deadline stays finite.
        let timeout_ms = u32::try_from(options.load_timeout().as_millis())
            .unwrap_or(u32::MAX)
            .min(u32::MAX - 1);
        let mut executor = RemoteExecutor::new(self.process(), pid, execution, timeout_ms)?;
        let module = match method {
            Method::LoadLibrary => remote_load_library(
                self.process(),
                &mut executor,
                load_library as u64,
                &path_wide,
                false,
            )?,
            Method::ManualMap => manual_map(
                self.process(),
                &mut executor,
                dll,
                &path_wide,
                options.manual_map(),
                load_library as u64,
                bits64,
            )?,
        };
        Ok(InjectReport {
            target_pid: pid,
            module: Some(module),
            status: InjectStatus::Injected { method, execution },
        })
    }
}

/// The source's `manual_map::remote::inject`: validate, allocate, resolve
/// imports, write, protect, run the entry stub, keep the image resident.
#[allow(clippy::too_many_arguments)]
fn manual_map(
    process: &Process,
    executor: &mut RemoteExecutor,
    dll: &Path,
    path_wide: &[u16],
    options: &ManualMapOptions,
    load_library: u64,
    bits64: bool,
) -> Result<u64, InjectError> {
    let file = std::fs::read(dll).map_err(|source| InjectError::Io {
        path: dll.to_path_buf(),
        source,
    })?;
    if file.len() > options.max_image_bytes() {
        return Err(InjectError::ImageTooLarge);
    }
    let parsed = MappedImage::new(&file, 0)
        .map_err(|error| InjectError::rejected("manual_pe", error.to_string()))?;
    if parsed.pe.is_64_bit() != bits64 {
        // Additive fail-closed rejection: executing the stub needs matching
        // bitness (recorded in the inj-i3 review record).
        return Err(InjectError::Unsupported {
            operation: "manual map",
            reason: "the image bitness does not match the target process",
        });
    }
    let image_size = parsed.bytes.len();
    let allocation = process
        .allocate(image_size, Protection::READ | Protection::WRITE)
        .map_err(|source| InjectError::memory("manual_image_alloc", source))?;
    let mut image_allocation = KeepableAllocation::new(allocation);
    let remote_base = image_allocation.base().get();
    let mut image = MappedImage::new(&file, remote_base)
        .map_err(|error| InjectError::rejected("manual_pe", error.to_string()))?;
    let mut resolver = ImportResolver::new(process, load_library, executor);
    resolver.resolve(&mut image)?;
    let tls = image
        .tls()
        .map_err(|error| InjectError::rejected("manual_tls", error.to_string()))?;
    let tls_alloc = if tls.is_some() {
        let name = CString::new("TlsAlloc")
            .map_err(|_| InjectError::rejected("manual_tls", "import name contains NUL"))?;
        resolver.resolve_named(&name)?
    } else {
        0
    };
    write_verified(
        process,
        Address::new(remote_base),
        &image.bytes,
        "manual_image_write",
    )?;
    protect_image(process, Address::new(remote_base), &image)?;
    executor
        .handle()
        .flush_instruction_cache(remote_base as usize, image.bytes.len())
        .map_err(|error| InjectError::Platform {
            code: "manual_cache_flush",
            os_code: error.os_code,
        })?;

    let stub_allocation = process
        .allocate(
            0x1000,
            Protection::READ | Protection::WRITE | Protection::EXECUTE,
        )
        .map_err(|source| InjectError::memory("manual_stub_alloc", source))?;
    let mut stub_allocation = KeepableAllocation::new(stub_allocation);
    let stub_address = stub_allocation.base().get();
    let (stub, context_address, path_address) = if bits64 {
        (
            build_entry_stub_x64(),
            stub_address + 0x100,
            stub_address + 0x140,
        )
    } else {
        (
            build_entry_stub(),
            stub_address + 0x80,
            stub_address + 0x100,
        )
    };
    let (tls_index, callbacks) = tls
        .map(|tls| (tls.index_address, tls.callbacks))
        .unwrap_or((0, 0));
    let entry_address = if bits64 {
        remote_base
            .checked_add(u64::from(image.pe.entry_point_rva))
            .ok_or_else(|| InjectError::rejected("manual_entry", "entry address overflow"))?
    } else {
        u64::from(
            u32::try_from(remote_base)
                .ok()
                .and_then(|base| base.checked_add(image.pe.entry_point_rva))
                .ok_or_else(|| InjectError::rejected("manual_entry", "entry address overflow"))?,
        )
    };
    let context = build_context(
        bits64,
        remote_base,
        entry_address,
        callbacks,
        path_address,
        tls_alloc,
        tls_index,
    )?;
    write_verified(
        process,
        Address::new(stub_address),
        &stub,
        "manual_stub_write",
    )?;
    write_verified(
        process,
        Address::new(context_address),
        &context,
        "manual_context_write",
    )?;
    let path: Vec<u8> = path_wide
        .iter()
        .copied()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    if !stub_path_fits(stub_address, path_address, path.len()) {
        // Bounded before the write: a failed write may already have modified
        // the target (additive rejection; the source would have written out
        // of bounds).
        return Err(InjectError::rejected(
            "path_too_long",
            "the DLL path exceeds the entry stub allocation",
        ));
    }
    write_verified(
        process,
        Address::new(path_address),
        &path,
        "manual_path_write",
    )?;

    let result_offset = if bits64 { 0x20_u64 } else { 0x10_u64 };
    match executor.call(stub_address, context_address) {
        Ok(exit_code) => {
            // The image and its loader stub stay resident by design (the
            // source keeps both allocations on success).
            image_allocation.keep();
            stub_allocation.keep();
            if exit_code == 0 {
                return Err(InjectError::Entry);
            }
            Ok(remote_base)
        }
        Err(failure) => {
            image_allocation.keep();
            stub_allocation.keep();
            let failure_code = failure.error.code;
            let argument_in_use = failure.argument_in_use;
            let stage = process.read_value::<u32>(Address::new(context_address + result_offset));
            let (stage_text, read_cause) = match stage {
                Ok(value) => (value.to_string(), None),
                Err(error) => ("unreadable".to_owned(), Some(error)),
            };
            // The source's message is kept exactly; when the stage read also
            // failed, both causes stay reachable (composite failures keep
            // both causes).
            let message = format!("{}; entry stage={stage_text}", failure.error.message());
            let source: Box<dyn std::error::Error + Send + Sync> = match read_cause {
                Some(read) => Box::new(BothCauses::new(failure.error, read)),
                None => Box::new(failure.error),
            };
            Err(InjectError::Execution(ExecutionError::with_source(
                failure_code,
                message,
                argument_in_use,
                true,
                source,
            )))
        }
    }
}

/// The entry-stub context layout (i686 u32 slots at `stub + 0x80`, x64 u64
/// slots at `stub + 0x100`): `[image_base, entry, callbacks, path, result,
/// tls_alloc, tls_index_slot]`.
fn build_context(
    bits64: bool,
    remote_base: u64,
    entry_address: u64,
    callbacks: u64,
    path_address: u64,
    tls_alloc: u64,
    tls_index: u64,
) -> Result<Vec<u8>, InjectError> {
    let mut context = Vec::new();
    for value in [
        remote_base,
        entry_address,
        callbacks,
        path_address,
        0,
        tls_alloc,
        tls_index,
    ] {
        if bits64 {
            context.extend(value.to_le_bytes());
        } else {
            let value = u32::try_from(value)
                .map_err(|_| InjectError::rejected("manual_entry", "entry address overflow"))?;
            context.extend(value.to_le_bytes());
        }
    }
    Ok(context)
}

/// The target's machine architecture, read from its main module's PE header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MachineKind {
    /// `IMAGE_FILE_MACHINE_I386`.
    I386,
    /// `IMAGE_FILE_MACHINE_AMD64`.
    Amd64,
    /// Any other or unreadable machine (fail closed).
    Other(u16),
}

/// The injector build's machine architecture.
fn build_machine() -> MachineKind {
    if cfg!(target_arch = "x86") {
        MachineKind::I386
    } else if cfg!(target_arch = "x86_64") {
        MachineKind::Amd64
    } else {
        MachineKind::Other(0)
    }
}

/// Reads the machine field of the target's main executable PE header. The
/// executable is positively identified by its file name matching the
/// process name (the module table is sorted by load address, so the first
/// entry can be a DLL); the header must fit inside the module. Any
/// inability to establish it is `Unsupported` (fail closed).
fn target_machine(process: &Process) -> Result<MachineKind, InjectError> {
    fn unestablished() -> InjectError {
        InjectError::Unsupported {
            operation: "inject",
            reason: "the target machine architecture could not be established",
        }
    }

    let name = process
        .name()
        .map_err(|source| InjectError::memory("module_snapshot", source))?
        .ok_or_else(unestablished)?;
    let modules = process
        .modules()
        .map_err(|source| InjectError::memory("module_snapshot", source))?;
    let main = modules
        .iter()
        .find(|module| module.name().eq_ignore_ascii_case(&name))
        .ok_or_else(unestablished)?;
    let base = main.base().get();
    let mut dos = [0_u8; 0x40];
    if main.size() < dos.len() as u64 || process.read(Address::new(base), &mut dos).is_err() {
        return Err(unestablished());
    }
    let lfanew = u64::from(u32::from_le_bytes([
        dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f],
    ]));
    let mut pe = [0_u8; 6];
    if lfanew + pe.len() as u64 > main.size()
        || process.read(Address::new(base + lfanew), &mut pe).is_err()
    {
        return Err(unestablished());
    }
    classify_pe_machine(&dos, &pe).ok_or_else(unestablished)
}

/// Classifies a PE machine from the DOS header and the PE signature plus
/// machine bytes (`None` for malformed headers).
fn classify_pe_machine(dos: &[u8], pe: &[u8]) -> Option<MachineKind> {
    if dos.len() < 0x40 || dos.get(..2)? != b"MZ" || pe.len() < 6 || pe.get(..4)? != b"PE\0\0" {
        return None;
    }
    Some(match u16::from_le_bytes([pe[4], pe[5]]) {
        0x014c => MachineKind::I386,
        0x8664 => MachineKind::Amd64,
        other => MachineKind::Other(other),
    })
}

/// Whether the entry-stub path write fits the stub allocation (the write
/// must be bounded before it is issued; a failed write may already have
/// modified the target).
fn stub_path_fits(stub_address: u64, path_address: u64, path_len: usize) -> bool {
    match path_address.checked_add(path_len as u64) {
        Some(end) => end <= stub_address + 0x1000,
        None => false,
    }
}

/// The source's `write_remote`: write, read back, require an exact match
/// (`manual_write_mismatch` keeps the source's message shape).
fn write_verified(
    process: &Process,
    address: Address,
    bytes: &[u8],
    code: &'static str,
) -> Result<(), InjectError> {
    process
        .write(address, bytes)
        .map_err(|source| InjectError::memory(code, source))?;
    let mut read_back = vec![0_u8; bytes.len()];
    // The source reports read failures and mismatches with the same code and
    // message (`manual_write_mismatch`, "{code}: remote bytes did not read
    // back exactly"); the cause stays in the source chain.
    if let Err(source) = process.read(address, &mut read_back) {
        return Err(InjectError::rejected_with_source(
            "manual_write_mismatch",
            format!("{code}: remote bytes did not read back exactly"),
            source,
        ));
    }
    if read_back != bytes {
        return Err(InjectError::rejected(
            "manual_write_mismatch",
            format!("{code}: remote bytes did not read back exactly"),
        ));
    }
    Ok(())
}

/// The source's `protect_image`: headers read-only, sections per the
/// `section_protection` table.
fn protect_image(process: &Process, base: Address, image: &MappedImage) -> Result<(), InjectError> {
    process
        .protect(base, image.pe.size_of_headers as usize, Protection::READ)
        .map_err(|source| InjectError::memory("manual_header_protect", source))?;
    for section in &image.pe.sections {
        let size = section.loaded_size() as usize;
        if size == 0 {
            continue;
        }
        let protection = section_protection(section);
        let target = Address::new(base.get() + u64::from(section.virtual_address));
        process
            .protect(target, size, protection_flags(protection))
            .map_err(|source| InjectError::memory("manual_section_protect", source))?;
    }
    Ok(())
}

/// The source's `PAGE_*` table expressed as memdiver [`Protection`] flags.
///
/// `WriteCopy` maps to `Protection::WRITE` alone; memdiver deliberately
/// cannot represent write-without-read pages (`protection_to_page` returns
/// `None`) and rejects the change — a fail-closed deviation recorded as
/// GAPS-005. `Execute` maps to `EXECUTE` alone, matching the source's
/// `PAGE_EXECUTE` for execute-without-read sections.
fn protection_flags(protection: SectionProtection) -> Protection {
    match protection {
        SectionProtection::ExecuteReadWrite => {
            Protection::READ | Protection::WRITE | Protection::EXECUTE
        }
        SectionProtection::ExecuteRead => Protection::READ | Protection::EXECUTE,
        SectionProtection::Execute => Protection::EXECUTE,
        SectionProtection::ReadWrite => Protection::READ | Protection::WRITE,
        SectionProtection::ReadOnly => Protection::READ,
        SectionProtection::WriteCopy => Protection::WRITE,
        SectionProtection::NoAccess => Protection::empty(),
    }
}

/// The source's `manual_map::mapping_exists`: walk `VirtualQueryEx` regions
/// for an earlier map of the same image.
pub(crate) mod mapping_exists {
    use memdiver_inject_sys::{InjectorHandle, virtual_query};

    use super::*;

    pub(crate) fn run(process: &Process, dll: &Path) -> Result<bool, InjectError> {
        let handle =
            InjectorHandle::open(process.pid()).map_err(|error| InjectError::Platform {
                code: error.code,
                os_code: error.os_code,
            })?;
        scan(process, &handle, dll)
    }

    fn scan(process: &Process, handle: &InjectorHandle, dll: &Path) -> Result<bool, InjectError> {
        let file = std::fs::read(dll).map_err(|source| InjectError::Io {
            path: dll.to_path_buf(),
            source,
        })?;
        let expected = ImageInfo::parse(&file)
            .map_err(|error| InjectError::rejected("manual_pe", error.to_string()))?;
        let header_len = (expected.size_of_headers as usize).min(file.len());
        // The source scans 0x10000..0x8000_0000 (its PE32 world). On x64
        // targets the scan is extended to the Windows x64 user-mode limit
        // 0x0000_8000_0000_0000 (where the last real region ends the loop);
        // recorded in the parity list as an additive widening.
        let ceiling = if is_bits64(process)? {
            0x0000_8000_0000_0000_u64
        } else {
            0x8000_0000_u64
        };
        let mut address = 0x10000_u64;
        while address < ceiling {
            let region = match virtual_query(handle, address) {
                Ok(Some(region)) => region,
                Ok(None) => {
                    // The source treats "no such region" as "skip 64 KiB".
                    address = address.saturating_add(0x10000);
                    continue;
                }
                Err(error) => {
                    // Not an ordinary gap: on x64 the skip loop would run
                    // across an unbounded address space while the target is
                    // gone. Terminal, with the OS code kept.
                    return Err(InjectError::Platform {
                        code: "manual_scan",
                        os_code: error.os_code,
                    });
                }
            };
            let base = region.base;
            let next = base
                .checked_add(region.size.max(1))
                .ok_or_else(|| InjectError::rejected("manual_scan", "virtual address overflow"))?;
            if region.committed
                && region.private
                && region.allocation_base == region.base
                && read_remote_bytes(process, base, header_len).is_some_and(|header| {
                    let Ok(candidate) = ImageInfo::parse(&header) else {
                        return false;
                    };
                    headers_match(&expected, &candidate)
                        && first_section_matches(&expected, &file, process, Address::new(base))
                            .unwrap_or(false)
                })
            {
                return Ok(true);
            }
            if next <= address {
                return Err(InjectError::rejected(
                    "manual_scan",
                    "virtual query did not advance",
                ));
            }
            address = next;
        }
        Ok(false)
    }

    /// The source's `read_remote` in this scan: any failure is a non-match.
    fn read_remote_bytes(process: &Process, address: u64, length: usize) -> Option<Vec<u8>> {
        let mut bytes = vec![0_u8; length];
        process.read(Address::new(address), &mut bytes).ok()?;
        Some(bytes)
    }

    /// The source's five-field identity check.
    fn headers_match(expected: &ImageInfo, candidate: &ImageInfo) -> bool {
        candidate.timestamp == expected.timestamp
            && candidate.size_of_image == expected.size_of_image
            && candidate.entry_point_rva == expected.entry_point_rva
            && candidate.image_base == expected.image_base
            && candidate.machine == expected.machine
    }

    /// The source's first-section check: `raw_size >= 16` and the first 16
    /// raw bytes equal the live bytes at `base + virtual_address`.
    fn first_section_matches(
        expected: &ImageInfo,
        file: &[u8],
        process: &Process,
        base: Address,
    ) -> Option<bool> {
        let section = expected.sections.first()?;
        if section.size_of_raw_data < 16 {
            return Some(false);
        }
        let raw = section.raw_bytes(file)?;
        if raw.len() < 16 {
            return Some(false);
        }
        let mut live = [0_u8; 16];
        let at = Address::new(base.get() + u64::from(section.virtual_address));
        process.read(at, &mut live).ok()?;
        Some(live == raw[..16])
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::test_image::{self, ImageSpec};

        fn dll_file() -> Vec<u8> {
            ImageSpec {
                writes: vec![(0x96, 0x2000_u16.to_le_bytes().to_vec())],
                ..ImageSpec::default()
            }
            .build()
        }

        #[test]
        fn headers_match_compares_the_five_identity_fields() {
            let file = dll_file();
            let expected = ImageInfo::parse(&file).expect("expected");
            let candidate = ImageInfo::parse(&file).expect("candidate");
            assert!(headers_match(&expected, &candidate));
            let mut other = candidate.clone();
            other.timestamp ^= 1;
            assert!(!headers_match(&expected, &other));
            let mut other = ImageInfo::parse(&file).expect("candidate");
            other.image_base ^= 1;
            assert!(!headers_match(&expected, &other));
        }

        #[test]
        fn first_section_short_raw_data_is_not_a_match() {
            let file = dll_file();
            let mut image = ImageInfo::parse(&file).expect("image");
            image.sections[0].size_of_raw_data = 2;
            let process = Process::open(std::process::id()).expect("own process");
            // The raw-size guard fires before any remote read; the read path
            // itself is covered by the I4 mapping-scan tests.
            assert_eq!(
                first_section_matches(&image, &file, &process, Address::NULL),
                Some(false)
            );
            let _ = test_image::RDATA_RVA;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_mapping_matches_the_source_table() {
        assert_eq!(
            protection_flags(SectionProtection::ExecuteReadWrite),
            Protection::READ | Protection::WRITE | Protection::EXECUTE
        );
        assert_eq!(
            protection_flags(SectionProtection::Execute),
            Protection::EXECUTE
        );
        assert_eq!(
            protection_flags(SectionProtection::WriteCopy),
            Protection::WRITE
        );
        assert_eq!(
            protection_flags(SectionProtection::NoAccess),
            Protection::empty()
        );
    }

    #[test]
    fn context_layout_uses_the_right_slot_width() {
        let x86 = build_context(false, 1, 2, 3, 4, 5, 6).expect("x86");
        assert_eq!(x86.len(), 28);
        assert_eq!(&x86[0..4], &1_u32.to_le_bytes());
        assert_eq!(&x86[16..20], &0_u32.to_le_bytes());
        let x64 = build_context(true, 1, 2, 3, 4, 5, 6).expect("x64");
        assert_eq!(x64.len(), 56);
        assert_eq!(&x64[32..40], &0_u64.to_le_bytes());
    }

    #[test]
    fn stub_path_overflow_is_rejected_before_any_write() {
        // The path sits at stub + 0x100 in a 0x1000 allocation: exactly
        // 0xF00 bytes fit, one byte more does not.
        assert!(stub_path_fits(0x1000_0000, 0x1000_0100, 0x0f00));
        assert!(!stub_path_fits(0x1000_0000, 0x1000_0100, 0x0f01));
        assert!(!stub_path_fits(0, u64::MAX - 4, 16));
    }

    #[test]
    fn machine_classification_covers_supported_unknown_and_malformed_headers() {
        let mut dos = [0_u8; 0x40];
        dos[..2].copy_from_slice(b"MZ");
        dos[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        let pe_i386 = [b'P', b'E', 0, 0, 0x4c, 0x01];
        let pe_amd64 = [b'P', b'E', 0, 0, 0x64, 0x86];
        let pe_arm64 = [b'P', b'E', 0, 0, 0x64, 0xaa];
        assert_eq!(classify_pe_machine(&dos, &pe_i386), Some(MachineKind::I386));
        assert_eq!(
            classify_pe_machine(&dos, &pe_amd64),
            Some(MachineKind::Amd64)
        );
        assert_eq!(
            classify_pe_machine(&dos, &pe_arm64),
            Some(MachineKind::Other(0xaa64))
        );
        // Malformed headers classify as None (fail closed upstream).
        let mut bad_dos = dos;
        bad_dos[..2].copy_from_slice(b"XX");
        assert_eq!(classify_pe_machine(&bad_dos, &pe_i386), None);
        assert_eq!(
            classify_pe_machine(&dos, &[b'X', b'X', 0, 0, 0x4c, 0x01]),
            None
        );
        assert_eq!(classify_pe_machine(&dos[..2], &pe_i386), None);
    }

    #[test]
    fn context_narrowing_rejects_values_outside_the_32_bit_range() {
        let error =
            build_context(false, u64::from(u32::MAX) + 1, 2, 3, 4, 5, 6).expect_err("narrowing");
        assert_eq!(error.code(), "manual_entry");
    }
}
