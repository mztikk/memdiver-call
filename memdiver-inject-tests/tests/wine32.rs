//! Native Linux caller into a 32-bit Windows PE under Wine: the I5 stretch
//! suite for `memdiver_inject::wine`.
//!
//! This suite is opt-in because it needs Wine, MinGW and prebuilt i686
//! fixtures:
//!
//! ```sh
//! cargo build -p memdiver-inject-tests --target i686-pc-windows-gnu
//! WINEPREFIX="$PWD/target/wine32-test-prefix" WINEDEBUG=-all \
//!     cargo test -p memdiver-inject-tests --features wine32-tests --test wine32
//! ```
//!
//! The fixture location is taken from `MEMDIVER_INJECT_WINE32_FIXTURE_DIR`
//! or discovered under the workspace `target/i686-pc-windows-gnu` tree.
//! The test process becomes a child subreaper so the PE-hosting process
//! stays traceable after the `wine` launcher exits, and fixtures are
//! serialized (one spinning 32-bit process at a time).

#![cfg(all(target_os = "linux", feature = "wine32-tests"))]

use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, Once, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use memdiver::{Address, Process, RegionKind};
use memdiver_call::{CallAbi, CallOptions, RemoteCaller};
use memdiver_image::PeImage;
use memdiver_inject::InjectError;
use memdiver_inject::wine::WineInjector;

/// Value the fixture's `DllMain` writes at `g_marker`.
const MARKER_VALUE: u32 = 0xC0FFEE01;

/// Value the fixture's TLS callback writes at `g_tls_marker`.
const TLS_MARKER_VALUE: u32 = 0xC0FFEE02;

/// Serializes Wine fixtures: one prefix, one spinning 32-bit process.
static SERIAL: Mutex<()> = Mutex::new(());

/// Set once per test process.
static SUBREAPER: Once = Once::new();

fn init() {
    SUBREAPER.call_once(|| {
        // SAFETY: `PR_SET_CHILD_SUBREAPER` takes scalar arguments.
        let _ = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    });
}

/// Walks up from the test binary to the cargo target directory.
fn target_directory() -> PathBuf {
    let executable = std::env::current_exe().expect("current executable");
    for ancestor in executable.ancestors() {
        if ancestor.join("i686-pc-windows-gnu").is_dir() {
            return ancestor.to_path_buf();
        }
    }
    panic!(
        "could not locate the cargo target directory from {}; set \
         MEMDIVER_INJECT_WINE32_FIXTURE_DIR to the fixture build output",
        executable.display()
    );
}

/// The directory holding the prebuilt i686 fixtures.
fn fixture_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("MEMDIVER_INJECT_WINE32_FIXTURE_DIR") {
        return PathBuf::from(dir);
    }
    // Cargo keeps build-script outputs in `build/<pkg>/<hash>/out` (cargo
    // 1.100 keeps test binaries under the build tree too, so walks anchored
    // at `current_exe` cannot rely on the profile layout).
    let build = target_directory()
        .join("i686-pc-windows-gnu")
        .join("debug")
        .join("build")
        .join("memdiver-inject-tests");
    let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = fs::read_dir(&build)
        .expect("read i686 build directory")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path().join("out"))
        .filter(|out| out.join("fixture_host.exe").is_file())
        .filter_map(|out| {
            let modified = fs::metadata(&out).and_then(|meta| meta.modified()).ok()?;
            Some((modified, out))
        })
        .collect();
    candidates.sort();
    candidates.pop().map(|(_, out)| out).unwrap_or_else(|| {
        panic!(
            "no fixture output under {}; run `cargo build -p memdiver-inject-tests \
             --target i686-pc-windows-gnu` or set MEMDIVER_INJECT_WINE32_FIXTURE_DIR",
            build.display()
        )
    })
}

/// Returns a writable Wine prefix.
fn wine_prefix() -> PathBuf {
    let prefix = std::env::var_os("MEMDIVER_INJECT_WINE32_WINEPREFIX")
        .map(PathBuf::from)
        .unwrap_or_else(|| target_directory().join("wine32-test-prefix"));
    fs::create_dir_all(&prefix).expect("create Wine prefix");
    prefix
}

/// The fixture DLL's file, parsed once for the marker RVAs and linked base.
fn fixture_dll_bytes() -> Vec<u8> {
    fs::read(fixture_dir().join("fixture_dll.dll")).expect("read fixture_dll.dll")
}

/// The RVA of an exported symbol in the fixture DLL.
fn fixture_export_rva(file: &[u8], name: &str) -> u32 {
    let image = PeImage::parse(file).expect("parse fixture_dll.dll");
    image
        .exports()
        .expect("fixture exports")
        .iter()
        .find(|export| export.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("fixture export {name} missing"))
        .rva
}

/// The fixture DLL's linked (preferred) image base.
fn fixture_linked_base(file: &[u8]) -> u64 {
    PeImage::parse(file)
        .expect("parse fixture_dll.dll")
        .image_base()
}

/// The Windows-side form of an absolute Linux path (the `Z:` drive maps to
/// the Unix root).
fn windows_path(path: &Path) -> String {
    format!("Z:{}", path.display().to_string().replace('/', "\\"))
}

/// A spinning 32-bit Windows fixture hosted by Wine.
struct WineHost {
    launcher: Child,
    pid: u32,
    safe_point: u64,
    _serial: std::sync::MutexGuard<'static, ()>,
}

impl WineHost {
    fn spawn() -> Self {
        let serial = SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        init();
        let host_exe = fixture_dir().join("fixture_host.exe");
        let mut launcher = Command::new("wine")
            .arg(&host_exe)
            .env("WINEPREFIX", wine_prefix())
            .env("WINEDEBUG", "-all")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn wine; is Wine installed?");

        let stdout = launcher.stdout.take().expect("fixture stdout");
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) if line.starts_with("READY ") => {
                        let _ = sender.send(line.trim().to_owned());
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
        let ready = match receiver.recv_timeout(Duration::from_secs(30)) {
            Ok(line) => line,
            Err(_) => {
                let _ = launcher.kill();
                let _ = launcher.wait();
                panic!("the Wine fixture did not print READY within 30s");
            }
        };
        let safe_point = ready
            .split_whitespace()
            .find_map(|field| field.strip_prefix("spin="))
            .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
            .unwrap_or_else(|| panic!("READY line has no spin address: {ready}"));
        let pid = find_pe_process(std::process::id(), launcher.id(), Duration::from_secs(30))
            .unwrap_or_else(|| {
                let _ = launcher.kill();
                let _ = launcher.wait();
                panic!("could not find the PE-hosting process");
            });
        Self {
            launcher,
            pid,
            safe_point,
            _serial: serial,
        }
    }

    fn open(&self) -> WineInjector {
        WineInjector::open(self.pid, Address::new(self.safe_point))
            .unwrap_or_else(|error| panic!("WineInjector::open: {error:?}"))
    }

    fn alive(&self) -> bool {
        Path::new(&format!("/proc/{}", self.pid)).exists()
    }
}

impl Drop for WineHost {
    fn drop(&mut self) {
        // SAFETY: the PID is our descendant (subreaper) or the launcher's
        // child; killing it is the test cleanup.
        unsafe {
            libc::kill(self.pid as i32, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(self.pid as i32, &mut status, 0);
        }
        let _ = self.launcher.kill();
        let _ = self.launcher.wait();
    }
}

/// Finds the Linux process hosting the PE (cmdline carries the Windows-side
/// path `Z:\...`); scoped to our descendants via the parent chain.
fn find_pe_process(parent: u32, launcher: u32, timeout: Duration) -> Option<u32> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        for entry in fs::read_dir("/proc").ok()? {
            let Ok(entry) = entry else { continue };
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) else {
                continue;
            };
            let cmdline = String::from_utf8_lossy(&cmdline).replace('\0', " ");
            if !cmdline.contains("fixture_host") || !cmdline.contains("Z:\\") {
                continue;
            }
            let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            // `stat` is `pid (comm) state ppid ...`; `comm` can contain
            // spaces and parentheses, so split after the last ')'.
            let ppid = stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().nth(1))
                .and_then(|value| value.parse::<u32>().ok());
            if ppid == Some(parent) || ppid == Some(launcher) {
                return Some(pid);
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    None
}

/// Reads a `u32` marker at `base + rva`.
fn read_marker(process: &Process, base: u64, rva: u32) -> u32 {
    let mut bytes = [0_u8; 4];
    process
        .read(Address::new(base + u64::from(rva)), &mut bytes)
        .expect("read marker");
    u32::from_le_bytes(bytes)
}

/// The settled private-region (base, size) set (Wine retires the remote
/// call machinery asynchronously; 150 ms matches the Windows suite).
fn private_regions(process: &Process) -> Vec<(u64, u64)> {
    thread::sleep(Duration::from_millis(150));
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

/// No allocation of fixture scale (the failure fixtures carry ~4 MiB of
/// image) may appear or vanish across the failed map.
const FIXTURE_SCALE: u64 = 3 * 1024 * 1024;

fn assert_no_fixture_scale_leak(before: &[(u64, u64)], after: &[(u64, u64)]) {
    let before_set: HashSet<(u64, u64)> = before.iter().copied().collect();
    let after_set: HashSet<(u64, u64)> = after.iter().copied().collect();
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

#[test]
fn load_library_loads_the_fixture_dll_and_the_host_survives() {
    let host = WineHost::spawn();
    let injector = host.open();
    let dll = fixture_dir().join("fixture_dll.dll");
    let base = injector
        .load_library(&windows_path(&dll))
        .expect("LoadLibraryW");
    assert_ne!(base, 0, "LoadLibraryW must return the module base");
    // The load is verified through the target itself: `DllMain` wrote the
    // marker at the returned base. (The module scan cannot see Wine 32-bit
    // PE modules at all — GAPS-007 — so it is not the verifier here.)
    let marker = read_marker(
        injector.process(),
        base,
        fixture_export_rva(&fixture_dll_bytes(), "g_marker"),
    );
    assert_eq!(
        marker, MARKER_VALUE,
        "DllMain must have run at base {base:#x}"
    );
    assert!(host.alive(), "the target must survive the injection");
}

#[test]
fn manual_map_runs_dllmain_and_the_tls_callback_with_relocations() {
    let host = WineHost::spawn();
    let injector = host.open();
    let file = fixture_dll_bytes();
    let base = injector.manual_map(&file).expect("manual map");
    assert_ne!(
        base,
        fixture_linked_base(&file),
        "the allocated base must differ from the linked base so relocations run"
    );
    assert_eq!(
        read_marker(
            injector.process(),
            base,
            fixture_export_rva(&file, "g_marker")
        ),
        MARKER_VALUE,
        "DllMain must have run in the target"
    );
    assert_eq!(
        read_marker(
            injector.process(),
            base,
            fixture_export_rva(&file, "g_tls_marker")
        ),
        TLS_MARKER_VALUE,
        "the TLS callback must have run in the target"
    );
    assert!(host.alive(), "the target must survive the injection");
}

#[test]
fn remote_virtual_alloc_allocates_usable_memory() {
    // The I5 design names this mechanism explicitly: remote allocation by
    // calling `VirtualAlloc` in the target through `RemoteCaller::open_wine`
    // (the in-target `VirtualAlloc` takes no process handle).
    let host = WineHost::spawn();
    let injector = host.open();
    let virtual_alloc = injector
        .resolve_export("kernel32.dll", "VirtualAlloc")
        .expect("resolve VirtualAlloc");
    let caller = RemoteCaller::open_wine(host.pid).expect("open_wine");
    let options = CallOptions::new()
        .with_abi(CallAbi::Stdcall)
        .with_safe_point(Address::new(host.safe_point));
    let address = caller
        .call(
            Address::new(virtual_alloc),
            &[0x1000_0000, 0x1000, 0x3000, 0x04],
            &options,
        )
        .expect("VirtualAlloc call")
        & 0xFFFF_FFFF;
    assert_eq!(address, 0x1000_0000, "VirtualAlloc must place the region");
    let mut probe = [0_u8; 4];
    injector
        .process()
        .read(Address::new(address), &mut probe)
        .expect("the allocation must be readable");
}

#[test]
fn forwarded_exports_resolve_through_the_target_module_list() {
    let host = WineHost::spawn();
    let injector = host.open();
    // `GetLastError` is a forwarded export on Wine (kernel32 -> kernelbase
    // or ntdll): the resolution must follow the chain and stay inside a
    // module of the target.
    let address = injector
        .resolve_export("kernel32.dll", "GetLastError")
        .expect("resolve GetLastError");
    assert_ne!(address, 0);
    let module = injector
        .process()
        .module_at(Address::new(address))
        .expect("module_at")
        .expect("the resolved address must lie in a module");
    assert!(
        module.contains(Address::new(address)),
        "the containment invariant must hold"
    );
}

#[test]
fn a_missing_dependency_fails_cleanly_and_leaks_nothing() {
    let host = WineHost::spawn();
    let injector = host.open();
    let file = fs::read(fixture_dir().join("fixture_bad_import.dll")).expect("read fixture");
    let _ = injector
        .manual_map(&file)
        .expect_err("the dependency does not exist");
    let before = private_regions(injector.process());
    let error = injector
        .manual_map(&file)
        .expect_err("the dependency does not exist");
    assert_eq!(error.code(), "manual_import");
    let after = private_regions(injector.process());
    assert_no_fixture_scale_leak(&before, &after);
    assert!(host.alive(), "the target must survive the failed map");
}

#[test]
fn a_dead_target_fails_cleanly_without_panicking() {
    let host = WineHost::spawn();
    let injector = host.open();
    let pid = host.pid;
    drop(host); // the process is gone before any remote call
    let error: InjectError = injector
        .load_library("Z:\\definitely_missing_xyz.dll")
        .expect_err("the target is gone");
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "the fixture must actually be gone"
    );
    assert!(
        matches!(
            error.code(),
            "remote_call" | "load_library_failed" | "module_snapshot"
        ),
        "unexpected code: {}",
        error.code()
    );
}
