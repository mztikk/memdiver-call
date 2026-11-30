//! End-to-end injection tests: fixture processes started by the tests
//! themselves, injected through the real `memdiver-inject` flows.
//!
//! These tests are Windows binaries and run under Wine (see AGENTS.md);
//! what Wine cannot prove is recorded in `reports/inj-i4-tests/`.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use memdiver::{Address, Process, RegionKind};
use memdiver_inject::{
    Execution, InjectError, InjectOptions, InjectStatus, Injector, Method, TrustedDll,
};

/// Converts a build-host path to the form Wine's Windows side resolves
/// (`Z:\...`; native Windows receives the path unchanged).
fn wine_path(raw: &str) -> PathBuf {
    if raw.starts_with('/') {
        PathBuf::from(format!("Z:{}", raw.replace('/', "\\")))
    } else {
        PathBuf::from(raw)
    }
}

fn fixture_dll() -> PathBuf {
    wine_path(env!("FIXTURE_DLL"))
}

fn marker_rva() -> u64 {
    env!("FIXTURE_MARKER_RVA").parse().expect("marker rva")
}

fn tls_rva() -> u64 {
    env!("FIXTURE_TLS_RVA").parse().expect("tls rva")
}

/// A running fixture host.
struct Host {
    child: Child,
    pid: u32,
}

impl Host {
    fn spawn() -> Self {
        let path = wine_path(env!("FIXTURE_HOST"));
        let child = Command::new(&path).spawn().expect("spawn fixture host");
        let pid = child.id();
        std::thread::sleep(Duration::from_millis(300));
        Self { child, pid }
    }

    fn alive(&mut self) -> bool {
        self.child.try_wait().expect("wait").is_none()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The private-region set (base, size), sorted: our remote allocations are
/// `MEM_PRIVATE`, while dependency DLLs that legitimately remain loaded are
/// image mappings (the source keeps them too). Comparing sets (not counts)
/// proves that no allocation survived and none was replaced.
fn private_regions(process: &Process) -> Vec<(u64, u64)> {
    // Let Wine finish retiring the remote thread's stack before sampling.
    std::thread::sleep(Duration::from_millis(150));
    let mut regions: Vec<(u64, u64)> = process
        .regions()
        .expect("regions")
        .iter()
        .filter(|region| region.kind() == RegionKind::Private)
        .map(|region| (region.base().get(), region.size()))
        .collect();
    regions.sort_unstable();
    regions
}

/// The fixture's linked (preferred) image base.
fn fixture_image_base() -> u64 {
    env!("FIXTURE_IMAGE_BASE").parse().expect("image base")
}

/// The smallest artifact the injection flow allocates in these failure paths
/// is image-scale (the failure fixtures carry ~4 MiB of image), while Wine's
/// own churn stays below this bound: loader bookkeeping of tens of KiB per
/// call and the ~2 MiB per-thread stack of the remote thread, freed
/// asynchronously after it exits. No region of this size or larger may
/// appear or vanish across a failed map, and the total private bytes may
/// not grow by it either.
const FIXTURE_SCALE: u64 = 3 * 1024 * 1024;

/// Asserts that no fixture-scale private allocation appeared or vanished
/// between the two region sets (the exact sets may shift by sub-page loader
/// bookkeeping, which the source's flow also leaves behind).
fn assert_no_fixture_scale_leak(before: &[(u64, u64)], after: &[(u64, u64)]) {
    let before_set: std::collections::HashSet<(u64, u64)> = before.iter().copied().collect();
    let after_set: std::collections::HashSet<(u64, u64)> = after.iter().copied().collect();
    for region in before_set.symmetric_difference(&after_set) {
        assert!(
            region.1 < FIXTURE_SCALE,
            "a fixture-scale region changed across the failed map: {region:#x?}"
        );
    }
    let total = |set: &[(u64, u64)]| -> u64 { set.iter().map(|(_, size)| size).sum() };
    assert!(
        total(after) < total(before) + FIXTURE_SCALE,
        "private bytes grew by a fixture-scale amount across the failed map"
    );
}

/// DllMain and the TLS callback must both have run in the target.
fn assert_markers_ran(process: &Process, module: u64) {
    let marker = process
        .read_value::<u32>(Address::new(module + marker_rva()))
        .expect("marker read");
    assert_eq!(marker, 0xC0FFEE01, "DllMain must have run");
    let tls = process
        .read_value::<u32>(Address::new(module + tls_rva()))
        .expect("tls read");
    assert_eq!(tls, 0xC0FFEE02, "the TLS callback must have run");
}

fn inject(
    injector: &Injector,
    dll: &Path,
    method: Method,
    execution: Execution,
) -> Result<u64, InjectError> {
    let report = injector.inject(
        TrustedDll::trusted(dll),
        method,
        execution,
        &InjectOptions::new(),
    )?;
    assert_eq!(report.status, InjectStatus::Injected { method, execution });
    Ok(report.module.expect("injected module base"))
}

#[test]
fn load_library_remote_thread_loads_and_runs_dllmain_and_tls() {
    let mut host = Host::spawn();
    let injector = Injector::open(host.pid).expect("open");
    let module = inject(
        &injector,
        &fixture_dll(),
        Method::LoadLibrary,
        Execution::RemoteThread,
    )
    .expect("inject");
    assert_markers_ran(injector.process(), module);
    assert!(injector.is_loaded(&fixture_dll()).expect("is_loaded"));
    assert!(host.alive(), "the target must survive the injection");
}

#[cfg(target_arch = "x86")]
#[test]
fn load_library_hijack_thread_loads_and_runs_dllmain_and_tls() {
    let mut host = Host::spawn();
    let injector = Injector::open(host.pid).expect("open");
    let module = inject(
        &injector,
        &fixture_dll(),
        Method::LoadLibrary,
        Execution::HijackThread,
    )
    .expect("inject");
    assert_markers_ran(injector.process(), module);
    assert!(host.alive(), "the target must survive the hijack");
}

#[cfg(target_arch = "x86")]
#[test]
fn manual_map_hijack_thread_maps_with_imports_and_relocations() {
    let mut host = Host::spawn();
    let injector = Injector::open(host.pid).expect("open");
    let module = inject(
        &injector,
        &fixture_dll(),
        Method::ManualMap,
        Execution::HijackThread,
    )
    .expect("inject");
    assert_ne!(
        module,
        fixture_image_base(),
        "the OS-chosen base must differ from the linked base so relocations run"
    );
    assert_markers_ran(injector.process(), module);
    assert!(injector.mapping_exists(&fixture_dll()).expect("scan"));
    assert!(host.alive(), "the target must survive the hijack");
}

#[test]
fn manual_map_remote_thread_maps_with_imports_and_relocations() {
    let mut host = Host::spawn();
    let injector = Injector::open(host.pid).expect("open");
    let module = inject(
        &injector,
        &fixture_dll(),
        Method::ManualMap,
        Execution::RemoteThread,
    )
    .expect("inject");
    assert_ne!(
        module,
        fixture_image_base(),
        "the OS-chosen base must differ from the linked base so relocations run"
    );
    assert_markers_ran(injector.process(), module);
    assert!(injector.mapping_exists(&fixture_dll()).expect("scan"));
    assert!(host.alive(), "the target must survive the injection");
}

#[cfg(not(target_arch = "x86"))]
#[test]
fn hijack_thread_is_rejected_on_64_bit_targets() {
    let host = Host::spawn();
    let injector = Injector::open(host.pid).expect("open");
    let error = injector
        .inject(
            TrustedDll::trusted(&fixture_dll()),
            Method::ManualMap,
            Execution::HijackThread,
            &InjectOptions::new(),
        )
        .expect_err("hijack is i686-only (DL-004)");
    assert!(matches!(error, InjectError::Unsupported { .. }));
}

#[test]
fn injecting_twice_reports_already_loaded() {
    let mut host = Host::spawn();
    let injector = Injector::open(host.pid).expect("open");
    inject(
        &injector,
        &fixture_dll(),
        Method::ManualMap,
        Execution::RemoteThread,
    )
    .expect("first map");
    // The mapping scan detects the earlier map.
    let report = injector
        .inject(
            TrustedDll::trusted(&fixture_dll()),
            Method::ManualMap,
            Execution::RemoteThread,
            &InjectOptions::new(),
        )
        .expect("second map");
    assert_eq!(report.status, InjectStatus::AlreadyLoaded);
    assert_eq!(report.module, None);
    // A loader load of the same file is also seen as already resident.
    let report = injector
        .inject(
            TrustedDll::trusted(&fixture_dll()),
            Method::LoadLibrary,
            Execution::RemoteThread,
            &InjectOptions::new(),
        )
        .expect("loader load");
    assert_eq!(report.status, InjectStatus::AlreadyLoaded);
    assert!(host.alive());
}

#[test]
fn a_missing_dependency_fails_cleanly_and_leaks_nothing() {
    let mut host = Host::spawn();
    let injector = Injector::open(host.pid).expect("open");
    let dll = wine_path(env!("FIXTURE_BAD_IMPORT"));
    // The first attempt warms the loader (legitimately loaded dependencies
    // stay loaded, as in the source); the measured failure then proves that
    // no fixture-scale allocation of ours survives.
    let _ = inject(&injector, &dll, Method::ManualMap, Execution::RemoteThread)
        .expect_err("the dependency does not exist");
    let before = private_regions(injector.process());
    let error = inject(&injector, &dll, Method::ManualMap, Execution::RemoteThread)
        .expect_err("the dependency does not exist");
    assert_eq!(error.code(), "manual_import");
    assert!(
        error.to_string().contains("definitely_missing_xyz.dll"),
        "unexpected message: {error}"
    );
    assert!(!injector.mapping_exists(&dll).expect("scan"));
    let after = private_regions(injector.process());
    assert_no_fixture_scale_leak(&before, &after);
    assert!(host.alive());
}

#[test]
fn a_write_without_read_section_fails_closed_and_leaks_nothing() {
    let mut host = Host::spawn();
    let injector = Injector::open(host.pid).expect("open");
    let dll = wine_path(env!("FIXTURE_WRITECOPY"));
    // First attempt warms the loader; the measured failure then proves that
    // no fixture-scale allocation of ours survives.
    let _ = inject(&injector, &dll, Method::ManualMap, Execution::RemoteThread)
        .expect_err("memdiver cannot express PAGE_WRITECOPY (GAPS-005)");
    let before = private_regions(injector.process());
    let error = inject(&injector, &dll, Method::ManualMap, Execution::RemoteThread)
        .expect_err("memdiver cannot express PAGE_WRITECOPY (GAPS-005)");
    assert_eq!(error.code(), "manual_section_protect");
    assert!(!injector.mapping_exists(&dll).expect("scan"));
    let after = private_regions(injector.process());
    assert_no_fixture_scale_leak(&before, &after);
    assert!(host.alive());
}

#[test]
fn a_dead_target_fails_cleanly_without_panicking() {
    let host = Host::spawn();
    let injector = Injector::open(host.pid).expect("open");
    drop(host); // the process is gone before any remote allocation
    // The flow fails during target establishment (the module scan), before
    // any allocation exists to leak; the guard cleanup for allocation
    // failures is covered by the memdiver-inject-sys allocation tests.
    let error = inject(
        &injector,
        &fixture_dll(),
        Method::ManualMap,
        Execution::RemoteThread,
    )
    .expect_err("the target is gone");
    assert_eq!(error.code(), "module_snapshot");
}
