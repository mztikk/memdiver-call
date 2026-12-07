//! Native Linux caller into a 64-bit Windows PE under Wine.
//!
//! This suite is opt-in because it needs Wine, MinGW, and a prebuilt
//! `x86_64` Windows fixture:
//!
//! ```sh
//! cargo build -p memdiver-call-tests --target x86_64-pc-windows-gnu \
//!     --bin memdiver-call-fixture
//! WINEPREFIX="$PWD/target/wine64-test-prefix" WINEDEBUG=-all \
//!     cargo test -p memdiver-call-tests --features wine64-tests --test wine64 \
//!     -- --test-threads=1
//! ```
//!
//! The test process becomes a child subreaper so the PE-hosting process stays
//! traceable after the `wine` launcher exits.

#![cfg(all(target_os = "linux", feature = "wine64-tests"))]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, mpsc};
use std::thread;
use std::time::{Duration, Instant};

#[path = "common/structs.rs"]
mod structs;

use memdiver::{Address, Process, ProcessAccess};
use memdiver_call::{CallAbi, CallOptions, Error, Float, RemoteCaller, TargetKind};

/// Value returned by the fixture's `fixture_ping`.
const PING_VALUE: u64 = 0x5049_4E47;

/// A value only a full 64-bit argument and return carry intact.
const WIDE: u64 = 0x1122_3344_5566_7788;

/// Arguments of `fixture_fmix(1.5, 2, 0.25, 3, 8.0, -0.5)` as slot bits.
fn fmix_arguments() -> [u64; 6] {
    [
        1.5f64.to_bits(),
        2,
        u64::from(0.25f32.to_bits()),
        3,
        8.0f64.to_bits(),
        u64::from((-0.5f32).to_bits()),
    ]
}

/// Declares `fixture_fmix`'s floating-point arguments and `double` return.
fn with_fmix(options: CallOptions) -> CallOptions {
    options
        .with_float_arguments(&[
            (0, Float::F64),
            (2, Float::F32),
            (4, Float::F64),
            (5, Float::F32),
        ])
        .with_float_return(Float::F64)
}

/// What `fixture_fmix` returns for [`fmix_arguments`].
const FMIX_RESULT: f64 = 36.75;

/// Serializes Wine fixtures: one prefix, one fixture process at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// Set once per test process.
static SUBREAPER: Once = Once::new();

/// Makes each fixture's tag unique.
static NEXT_TAG: AtomicU64 = AtomicU64::new(0);

fn init() {
    SUBREAPER.call_once(|| {
        // SAFETY: `PR_SET_CHILD_SUBREAPER` takes scalar arguments.
        let _ = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    });
}

/// Returns the workspace target directory: `CARGO_TARGET_DIR` when set,
/// otherwise `target/` next to this crate's workspace manifest.
fn target_directory() -> PathBuf {
    if let Some(directory) = std::env::var_os("CARGO_TARGET_DIR") {
        return PathBuf::from(directory);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace directory")
        .join("target")
}

/// Locates the `x86_64` Windows fixture binary.
fn fixture_path() -> PathBuf {
    if let Some(path) = std::env::var_os("MEMDIVER_CALL_WINE64_FIXTURE") {
        return PathBuf::from(path);
    }
    let path = target_directory()
        .join("x86_64-pc-windows-gnu")
        .join("debug")
        .join("memdiver-call-fixture.exe");
    assert!(
        path.exists(),
        "missing 64-bit fixture at {}; run `cargo build -p memdiver-call-tests \
         --target x86_64-pc-windows-gnu --bin memdiver-call-fixture`",
        path.display()
    );
    path
}

/// Returns a writable Wine prefix.
fn wine_prefix() -> PathBuf {
    let prefix = std::env::var_os("MEMDIVER_CALL_WINEPREFIX")
        .map(PathBuf::from)
        .unwrap_or_else(|| target_directory().join("wine64-test-prefix"));
    fs::create_dir_all(&prefix).expect("create Wine prefix");
    prefix
}

/// How the fixture's main thread spends its time.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A tight loop around `fixture_tick`, entirely in PE code.
    Spin,
    /// Blocked reading standard input, inside Wine's Unix side.
    Block,
}

/// A 64-bit Windows fixture hosted by Wine.
struct WineFixture {
    launcher: Child,
    _stdin: Option<ChildStdin>,
    pid: i32,
    _serial: std::sync::MutexGuard<'static, ()>,
    add: u64,
    mix: u64,
    store: u64,
    ping: u64,
    exit: u64,
    buffer: u64,
    tick: u64,
    fmix: u64,
    fhalf: u64,
    structs: structs::StructAddresses,
}

impl WineFixture {
    fn spawn(mode: Mode) -> Self {
        let serial = SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        init();
        let tag = format!(
            "memdiver-call-64-{}-{}",
            std::process::id(),
            NEXT_TAG.fetch_add(1, Ordering::Relaxed)
        );
        let mut command = Command::new("wine");
        command
            .arg(fixture_path())
            .arg(format!("--tag={tag}"))
            .env("WINEPREFIX", wine_prefix())
            .env("WINEDEBUG", "-all")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        match mode {
            Mode::Spin => {
                command
                    .env("MEMDIVER_CALL_FIXTURE_SPIN", "1")
                    .stdin(Stdio::null());
            }
            // An open pipe keeps the fixture blocked in its read.
            Mode::Block => {
                command.stdin(Stdio::piped());
            }
        }
        let mut launcher = command.spawn().expect("spawn wine; is Wine installed?");
        let stdin = launcher.stdin.take();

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
        let ready = match receiver.recv_timeout(Duration::from_secs(60)) {
            Ok(line) => line,
            Err(_) => {
                let _ = launcher.kill();
                let _ = launcher.wait();
                panic!("Wine fixture did not print READY within 60s");
            }
        };
        let fields = parse_ready(&ready);
        let pid = find_pe_process(
            &tag,
            std::process::id(),
            launcher.id(),
            Duration::from_secs(30),
        )
        .unwrap_or_else(|| {
            let _ = launcher.kill();
            let _ = launcher.wait();
            panic!("could not find the PE-hosting process with tag {tag}");
        });

        Self {
            launcher,
            _stdin: stdin,
            pid: pid as i32,
            _serial: serial,
            add: number(&fields, "add"),
            mix: number(&fields, "mix"),
            store: number(&fields, "store"),
            ping: number(&fields, "ping"),
            exit: number(&fields, "exit"),
            buffer: number(&fields, "buffer"),
            tick: number(&fields, "tick"),
            fmix: number(&fields, "fmix"),
            fhalf: number(&fields, "fhalf"),
            structs: structs::StructAddresses::parse(|key| number(&fields, key)),
        }
    }

    fn open(&self) -> RemoteCaller {
        RemoteCaller::open_wine64(self.pid as u32)
            .unwrap_or_else(|error| panic!("open_wine64: {error:?}"))
    }

    fn options(&self) -> CallOptions {
        CallOptions::new().with_safe_point(Address::new(self.tick))
    }

    /// Returns an executable address of a Wine Unix library mapped into the
    /// fixture: code that is not in a PE image.
    fn unix_code(&self) -> u64 {
        let maps = fs::read_to_string(format!("/proc/{}/maps", self.pid)).expect("maps");
        maps.lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let range = fields.next()?;
                let permissions = fields.next()?;
                let path = fields.nth(3)?;
                (permissions.contains('x') && path.ends_with(".so"))
                    .then(|| range.split_once('-'))
                    .flatten()
                    .and_then(|(start, _)| u64::from_str_radix(start, 16).ok())
            })
            .next()
            .expect("an executable Unix library mapping")
    }
}

impl Drop for WineFixture {
    fn drop(&mut self) {
        // SAFETY: the PID is our descendant (subreaper) or the launcher's
        // child; killing it is the test cleanup.
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(self.pid, &mut status, 0);
        }
        let _ = self.launcher.kill();
        let _ = self.launcher.wait();
    }
}

/// Parses `key=value` fields after the `READY` marker.
fn parse_ready(line: &str) -> HashMap<String, String> {
    line.split_whitespace()
        .skip(1)
        .filter_map(|field| field.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

/// Parses a hexadecimal field.
fn number(fields: &HashMap<String, String>, key: &str) -> u64 {
    let raw = fields
        .get(key)
        .unwrap_or_else(|| panic!("READY line has no {key}: {fields:?}"));
    u64::from_str_radix(raw.trim_start_matches("0x"), 16)
        .unwrap_or_else(|_| panic!("bad {key}={raw}"))
}

/// Finds the Linux process that hosts the PE, matching the unique tag.
///
/// A 64-bit PE host keeps the Unix path of the `.exe` as its first argument;
/// a host that Wine relaunched shows the `Z:\` path instead.
fn find_pe_process(tag: &str, parent: u32, launcher: u32, timeout: Duration) -> Option<u32> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        for entry in fs::read_dir("/proc").ok()? {
            let Ok(entry) = entry else {
                continue;
            };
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
            let program = cmdline
                .split(|byte| *byte == 0)
                .next()
                .map(String::from_utf8_lossy)
                .unwrap_or_default()
                .to_ascii_lowercase();
            let cmdline = String::from_utf8_lossy(&cmdline).replace('\0', " ");
            if !cmdline.contains(tag) || !(cmdline.contains("Z:\\") || program.ends_with(".exe")) {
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

#[test]
fn open_wine64_detects_a_64_bit_target() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    assert_eq!(caller.target_kind(), TargetKind::Wine64);
    assert!(caller.target_kind().is_wine());
    let base = caller.wine_module_base().expect("module base");
    assert!(
        (base..base + 0x10_0000).contains(&fixture.tick),
        "tick {:#x} is not in the main module at {base:#x}",
        fixture.tick
    );
}

#[test]
fn new_wine64_adopts_only_a_writable_handle() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let pid = fixture.pid as u32;
    let read_only = Process::open_with(pid, ProcessAccess::ReadOnly).expect("read-only handle");
    let error = RemoteCaller::new_wine64(read_only).expect_err("read-only handle");
    assert!(
        matches!(error, Error::ReadOnly),
        "unexpected error: {error:?}"
    );
    let process = Process::open(pid).expect("writable handle");
    let caller = RemoteCaller::new_wine64(process).expect("new_wine64");
    assert_eq!(caller.target_kind(), TargetKind::Wine64);
    assert_eq!(
        caller
            .call(Address::new(fixture.ping), &[], &fixture.options())
            .expect("ping through the adopted handle"),
        PING_VALUE
    );
}

#[test]
fn call_export_is_unsupported_on_wine64() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    let error = caller
        .call_export("anything", "anything", &[], &fixture.options())
        .expect_err("call_export");
    assert!(
        matches!(error, Error::Unsupported { .. }),
        "unexpected error: {error:?}"
    );
}

#[test]
fn the_32_bit_constructor_refuses_a_64_bit_target() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let error = RemoteCaller::open_wine(fixture.pid as u32).expect_err("64-bit PE");
    assert!(
        matches!(&error, Error::Unsupported { reason, .. } if reason.contains("64-bit PE")),
        "unexpected error: {error:?}"
    );
}

#[test]
fn non_wine_process_is_rejected() {
    let mut child = Command::new("sleep").arg("5").spawn().expect("spawn sleep");
    let error = RemoteCaller::open_wine64(child.id()).expect_err("native child");
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        matches!(error, Error::Unsupported { .. }),
        "unexpected error: {error:?}"
    );
}

#[test]
fn calls_with_a_safe_point_pass_registers_and_the_stack() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    let options = fixture.options();
    assert_eq!(
        caller
            .call(Address::new(fixture.ping), &[], &options)
            .expect("ping"),
        PING_VALUE
    );
    // Full 64-bit arguments and return value.
    assert_eq!(
        caller
            .call(Address::new(fixture.add), &[WIDE, 0x1111], &options)
            .expect("add"),
        WIDE + 0x1111
    );
    // Arguments 5 and 6 travel on the stack above the shadow space.
    assert_eq!(
        caller
            .call(Address::new(fixture.mix), &[1, 2, 3, 4, 5, 6], &options)
            .expect("mix"),
        91
    );
    assert_eq!(
        caller
            .call(
                Address::new(fixture.mix),
                &[0, 0, 0, 0, 1 << 40, 1 << 41],
                &options
            )
            .expect("mix stack"),
        (5u64 << 40) + (6u64 << 41)
    );
}

#[test]
fn structs_by_value_and_variadic_functions() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    let options = fixture.options();
    structs::check_struct_arguments(&caller, &fixture.structs, &options);
    structs::check_struct_returns(&caller, &fixture.structs, &options);
    structs::check_variadic(&caller, &fixture.structs, &options);
    structs::check_struct_validation(&caller, &fixture.structs, &options);
    // The target keeps running: a plain call still works afterwards.
    let sum = caller
        .call(Address::new(fixture.add), &[2, 3], &options)
        .expect("add after the struct calls");
    assert_eq!(sum, 5);
}

#[test]
fn floating_point_arguments_use_xmm_by_position_and_return_in_xmm0() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    // Arguments 0 and 2 in XMM0 and XMM2, 1 and 3 in RDX and R9, and the
    // `double` 4 and the `float` 5 as stack slots above the shadow space.
    let result = caller
        .call(
            Address::new(fixture.fmix),
            &fmix_arguments(),
            &with_fmix(fixture.options()),
        )
        .expect("fmix");
    assert_eq!(f64::from_bits(result), FMIX_RESULT);

    let options = fixture
        .options()
        .with_float_arguments(&[(0, Float::F32)])
        .with_float_return(Float::F32);
    let half = caller
        .call(
            Address::new(fixture.fhalf),
            &[u64::from(5.0f32.to_bits())],
            &options,
        )
        .expect("fhalf");
    assert_eq!(half >> 32, 0, "an f32 result has only its low 32 bits");
    assert_eq!(f32::from_bits(half as u32), 2.5);
    // The thread's own state was restored: an integer call still works.
    assert_eq!(
        caller
            .call(Address::new(fixture.ping), &[], &fixture.options())
            .expect("ping"),
        PING_VALUE
    );
}

#[test]
fn pointer_arguments_reach_the_callee() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    caller
        .call(
            Address::new(fixture.store),
            &[fixture.buffer, WIDE],
            &fixture.options(),
        )
        .expect("store");
    let value: u64 = caller
        .process()
        .read_value(Address::new(fixture.buffer))
        .expect("read back");
    assert_eq!(value, WIDE);
}

#[test]
fn a_stop_in_pe_code_is_callable_without_a_safe_point() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    assert_eq!(
        caller
            .call(Address::new(fixture.add), &[2, 3], &CallOptions::new())
            .expect("add from the spin loop"),
        5
    );
}

#[test]
fn a_stop_in_wine_unix_code_is_refused_without_a_safe_point() {
    let fixture = WineFixture::spawn(Mode::Block);
    let caller = fixture.open();
    let error = caller
        .call(Address::new(fixture.add), &[2, 3], &CallOptions::new())
        .expect_err("blocked in a Wine syscall");
    assert!(
        matches!(error, Error::Unsupported { reason, .. } if reason.contains("outside 64-bit PE code")),
        "unexpected error: {error:?}"
    );
}

#[test]
fn a_safe_point_outside_a_pe_image_is_refused_before_arming() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    let options = CallOptions::new().with_safe_point(Address::new(fixture.unix_code()));
    let error = caller
        .call(Address::new(fixture.ping), &[], &options)
        .expect_err("Unix-side safe point");
    assert!(
        matches!(error, Error::InvalidAddress { reason, .. } if reason.contains("64-bit PE image")),
        "unexpected error: {error:?}"
    );
    // The target still answers through a PE safe point.
    assert_eq!(
        caller
            .call(Address::new(fixture.ping), &[], &fixture.options())
            .expect("ping after the refusal"),
        PING_VALUE
    );
}

#[test]
fn only_the_microsoft_x64_convention_applies() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    for abi in [
        CallAbi::Cdecl,
        CallAbi::Stdcall,
        CallAbi::Thiscall,
        CallAbi::Fastcall,
    ] {
        let error = caller
            .call(
                Address::new(fixture.add),
                &[2, 3],
                &fixture.options().with_abi(abi),
            )
            .expect_err("non-default convention");
        assert!(
            matches!(error, Error::Unsupported { .. }),
            "unexpected error: {error:?}"
        );
    }
    let error = caller
        .call(
            Address::new(fixture.add),
            &[2, 3],
            &fixture.options().with_wide_arguments(&[0]),
        )
        .expect_err("wide declaration");
    assert!(
        matches!(error, Error::Unsupported { .. }),
        "unexpected error: {error:?}"
    );
    let error = caller
        .call(Address::new(fixture.add), &[0; 7], &fixture.options())
        .expect_err("seven arguments");
    assert!(
        matches!(error, Error::InvalidArgument { index: 6, .. }),
        "unexpected error: {error:?}"
    );
}

#[test]
fn safe_point_timeout_is_reported() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    // `fixture_exit` is PE code the spin loop never runs.
    let options = CallOptions::new()
        .with_safe_point(Address::new(fixture.exit))
        .with_safe_point_timeout(Duration::from_millis(150));
    let error = caller
        .call(Address::new(fixture.ping), &[], &options)
        .expect_err("safe point timeout");
    assert!(
        matches!(error, Error::SafePointTimeout { .. }),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        caller
            .call(Address::new(fixture.ping), &[], &fixture.options())
            .expect("ping after the timeout"),
        PING_VALUE
    );
}

#[test]
fn non_executable_safe_point_is_rejected() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    let options = CallOptions::new().with_safe_point(Address::new(fixture.buffer));
    let error = caller
        .call(Address::new(fixture.ping), &[], &options)
        .expect_err("data safe point");
    assert!(
        matches!(error, Error::InvalidAddress { .. }),
        "unexpected error: {error:?}"
    );
}

#[test]
fn concurrent_calls_are_serialized() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = Arc::new(fixture.open());
    let add = fixture.add;
    let tick = fixture.tick;
    let mut threads = Vec::new();
    for round in 0..4u64 {
        let caller = Arc::clone(&caller);
        threads.push(thread::spawn(move || {
            caller.call(
                Address::new(add),
                &[round, WIDE],
                &CallOptions::new().with_safe_point(Address::new(tick)),
            )
        }));
    }
    for (round, thread) in threads.into_iter().enumerate() {
        assert_eq!(
            thread.join().expect("thread").expect("call"),
            WIDE + round as u64
        );
    }
}

#[test]
fn target_exit_during_call_is_an_error() {
    let fixture = WineFixture::spawn(Mode::Spin);
    let caller = fixture.open();
    let error = caller
        .call(Address::new(fixture.exit), &[], &fixture.options())
        .expect_err("target exit");
    let failure = match &error {
        Error::Cleanup {
            call: Some(inner), ..
        } => inner.as_ref(),
        other => other,
    };
    assert!(
        matches!(
            failure,
            Error::CallFailed { .. } | Error::TargetExited { .. } | Error::Memory { .. }
        ),
        "unexpected error: {error:?}"
    );
}
