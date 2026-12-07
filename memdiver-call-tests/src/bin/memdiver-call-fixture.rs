//! Test fixture for `memdiver-call`.
//!
//! The process prints a `READY` line with its PID and the addresses of the
//! functions the tests call, then blocks on standard input. `PING` is answered
//! with `PONG` so a test can prove the target survived and resumed.

use std::io::{self, Write};
use std::sync::atomic::AtomicU64;
use std::time::Duration;

/// Counter incremented by the frame-loop tick used by the Wine tests.
static TICK: AtomicU64 = AtomicU64::new(0);

/// 64-bit scratch buffer written by `fixture_store` and read by the parent.
///
/// The fixture never touches it anywhere else, so the parent can read it
/// without a race outside a call.
static BUFFER: AtomicU64 = AtomicU64::new(0);

/// Data export used to prove `call_export` rejects non-executable exports.
#[unsafe(no_mangle)]
pub static FIXTURE_DATA: u64 = 0x1234_5678_9ABC_DEF0;

/// Value returned by `fixture_ping`.
const PING_VALUE: u64 = 0x5049_4E47; // "PING"

/// Adds two 64-bit integers.
#[cfg(target_pointer_width = "64")]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_add(a: u64, b: u64) -> u64 {
    a.wrapping_add(b)
}

/// Adds two 32-bit integers (32-bit targets).
#[cfg(target_pointer_width = "32")]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_add(a: u32, b: u32) -> u64 {
    u64::from(a.wrapping_add(b))
}

/// Combines six 64-bit arguments with distinct weights.
#[cfg(target_pointer_width = "64")]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_mix(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 {
    a.wrapping_add(b.wrapping_mul(2))
        .wrapping_add(c.wrapping_mul(3))
        .wrapping_add(d.wrapping_mul(4))
        .wrapping_add(e.wrapping_mul(5))
        .wrapping_add(f.wrapping_mul(6))
}

/// Combines six 32-bit arguments with distinct weights (32-bit targets).
#[cfg(target_pointer_width = "32")]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_mix(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32) -> u64 {
    u64::from(
        a.wrapping_add(b.wrapping_mul(2))
            .wrapping_add(c.wrapping_mul(3))
            .wrapping_add(d.wrapping_mul(4))
            .wrapping_add(e.wrapping_mul(5))
            .wrapping_add(f.wrapping_mul(6)),
    )
}

/// Writes `value` to `pointer`, which the parent passes as a raw target
/// address.
#[cfg(target_pointer_width = "64")]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_store(pointer: u64, value: u64) {
    // SAFETY: the parent passes the address of `BUFFER`, an 8-byte-aligned
    // static in this process, as printed in the READY line.
    unsafe {
        std::ptr::write_unaligned(pointer as *mut u64, value);
    }
}

/// Writes the low 32 bits of `value` to `pointer` (32-bit targets).
#[cfg(target_pointer_width = "32")]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_store(pointer: u32, value: u32) {
    // SAFETY: the parent passes the address of `BUFFER`, an 8-byte-aligned
    // static in this process, as printed in the READY line. The write is
    // naturally aligned and stays inside the buffer.
    unsafe {
        std::ptr::write_unaligned(pointer as *mut u32, value);
    }
}

/// Returns a fixed value; proves a zero-argument call works.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_ping() -> u64 {
    PING_VALUE
}

/// Returns a 32-bit value; the upper half of the `u64` result is unspecified.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_flag() -> u32 {
    1
}

/// One iteration of the fixture's frame loop.
///
/// Its entry is used as the safe point for the Wine 32-bit tests: the spin
/// loop calls it repeatedly, so a hardware breakpoint there fires promptly
/// while the target is in 32-bit code.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_tick() -> u64 {
    TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Terminates the fixture process from inside a remote call.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_exit() -> u64 {
    std::process::exit(0)
}

/// A `SIGSEGV` handler that returns without resolving the fault.
///
/// Returning re-executes the faulting instruction, which faults again. It is a
/// Wine-free stand-in for a Windows exception whose dispatch cannot make
/// progress while the caller holds the thread (the `UndispatchedException`
/// wedge), gated by `MEMDIVER_CALL_FIXTURE_WEDGE` so other tests keep the
/// default fatal behaviour.
#[cfg(target_os = "linux")]
extern "C" fn swallow_segv(_signal: libc::c_int) {}

/// Faults at a fixed instruction a `swallow_segv`-style handler never resolves.
///
/// A remote call into it repeats the same fault at the same address forever, so
/// the caller must detect the wedge rather than grind on. Only meaningful once
/// `MEMDIVER_CALL_FIXTURE_WEDGE` has installed the handler.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_wedge() -> u64 {
    // SAFETY: an intentional null read; with `swallow_segv` installed the
    // handler returns without resolving it, so this instruction re-faults.
    unsafe { std::ptr::read_volatile(std::ptr::null::<u64>()) }
}

/// Terminates the calling thread without returning through the remote stub.
#[cfg(windows)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_exit_thread() -> u64 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ExitThread(exit_code: u32) -> !;
    }
    // SAFETY: terminating only the calling thread is the point of the test.
    unsafe { ExitThread(0) }
}

/// `stdcall` variant for Windows `x86`.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "stdcall" fn fixture_stdcall_add(a: u32, b: u32) -> u64 {
    u64::from(a.wrapping_add(b))
}

/// `fastcall` variant for Windows `x86`.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "fastcall" fn fixture_fastcall_add(a: u32, b: u32) -> u64 {
    u64::from(a.wrapping_add(b))
}

/// Adds two 64-bit integers; on `x86` each argument occupies two stack slots.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_add64(a: u64, b: u64) -> u64 {
    a.wrapping_add(b)
}

/// Mixes 32-bit and 64-bit arguments; on `x86` the wide ones use two slots.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_mix64(a: u32, b: u64, c: u32, d: u64) -> u64 {
    u64::from(a) ^ b.wrapping_mul(3) ^ (u64::from(c) << 32) ^ d.wrapping_mul(5)
}

/// `stdcall` variant with two 64-bit arguments.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "stdcall" fn fixture_stdcall64(a: u64, b: u64) -> u64 {
    a.wrapping_add(b)
}

/// `thiscall` variant with `this`, a 64-bit argument, and a 32-bit argument.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "thiscall" fn fixture_thiscall64(this: u32, transport: u64, seat: u32) -> u64 {
    u64::from(this) ^ transport ^ (u64::from(seat) << 32)
}

/// `thiscall` variant for Windows `x86`; `this` is ignored.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "thiscall" fn fixture_thiscall_add(this: u32, a: u32, b: u32) -> u64 {
    u64::from(this.wrapping_add(a).wrapping_add(b))
}

/// Mixes floating-point and integer arguments and returns a `double`.
///
/// Each convention places these six arguments differently: on the `x86`
/// stack (two slots for each `f64`), in `XMM0`/`RDX`/`XMM2`/`R9` and two stack
/// slots (Microsoft x64), or in `XMM0`-`XMM3` and `RDI`/`RSI` (SysV). Every
/// argument has its own weight, so a swapped or misplaced one changes the
/// result.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_fmix(a: f64, b: usize, c: f32, d: usize, e: f64, f: f32) -> f64 {
    a * 2.0 + b as f64 - f64::from(c) * 3.0 + d as f64 * 10.0 + e / 4.0 - f64::from(f)
}

/// Halves a `float`: an `f32` argument and an `f32` return.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_fhalf(value: f32) -> f32 {
    value * 0.5
}

/// `fastcall` with floating-point arguments: `ECX` and `EDX` take the integer
/// arguments `b` and `d`, and `a` and `c` go on the stack.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "fastcall" fn fixture_fastcall_float(a: f32, b: u32, c: f64, d: u32) -> f64 {
    f64::from(a) * 2.0 + f64::from(b) * 10.0 + c * 100.0 + f64::from(d) * 1000.0
}

/// `thiscall` with an `f32` argument and an `f32` return.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "thiscall" fn fixture_thiscall_float(this: u32, scale: f32) -> f32 {
    this as f32 * scale
}

/// `stdcall`: the callee pops three floating-point stack slots.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "stdcall" fn fixture_stdcall_float(a: f64, b: f32) -> f64 {
    a - f64::from(b)
}

/// `struct Pair { int32_t a, b; }`: 8 bytes, in registers everywhere.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Pair {
    a: i32,
    b: i32,
}

/// `struct Vec2 { float x, y; }`: one SSE eightbyte on SysV, an integer on
/// Microsoft x64.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Vec2 {
    x: f32,
    y: f32,
}

/// `struct Mixed { double d; int32_t i; }`: 16 bytes, an SSE and an integer
/// eightbyte on SysV, by pointer on Microsoft x64.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Mixed {
    d: f64,
    i: i32,
}

/// `struct Triple { int32_t a, b, c; }`: 12 bytes, two integer eightbytes on
/// SysV, by pointer on Microsoft x64, returned through a hidden pointer on
/// Windows.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Triple {
    a: i32,
    b: i32,
    c: i32,
}

/// `struct Big { int64_t v[5]; }`: 40 bytes, in memory everywhere.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Big {
    v: [i64; 5],
}

/// Weighs every field of five struct arguments of every class.
///
/// SysV places `weight` in `RDI`, `pair` in `RSI`, `vector` in `XMM0`,
/// `mixed` in `XMM1` and `RDX`, `big` on the stack and `triple` in `RCX` and
/// `R8`; Microsoft x64 passes `pair` and `vector` as integers and the others
/// by pointer to copies; `x86` copies them all onto the stack.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_struct_mix(
    weight: i32,
    pair: Pair,
    vector: Vec2,
    mixed: Mixed,
    big: Big,
    triple: Triple,
) -> i64 {
    let big: i64 = big
        .v
        .iter()
        .zip([19, 21, 23, 25, 27])
        .map(|(value, factor)| value * factor)
        .sum();
    i64::from(weight)
        + i64::from(pair.a) * 3
        + i64::from(pair.b) * 5
        + vector.x as i64 * 7
        + vector.y as i64 * 11
        + mixed.d as i64 * 13
        + i64::from(mixed.i) * 17
        + big
        + i64::from(triple.a) * 29
        + i64::from(triple.b) * 31
        + i64::from(triple.c) * 37
}

/// Five integers take five SysV registers, so `triple`, which needs two,
/// goes on the stack and `R9` stays unused.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_struct_spill(
    a: i32,
    b: i32,
    c: i32,
    d: i32,
    e: i32,
    triple: Triple,
) -> i64 {
    i64::from(a)
        + i64::from(b) * 2
        + i64::from(c) * 3
        + i64::from(d) * 4
        + i64::from(e) * 5
        + i64::from(triple.a) * 100
        + i64::from(triple.b) * 1000
        + i64::from(triple.c) * 10_000
}

/// Returns an 8-byte struct: `RAX` on `x86_64`, `EDX:EAX` on `x86`.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_make_pair(a: i32, b: i32) -> Pair {
    Pair { a, b: a * b }
}

/// Returns a 12-byte struct: `RAX` and `RDX` on SysV, through a hidden
/// pointer on Windows.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_make_triple(a: i32, scale: i32) -> Triple {
    Triple {
        a,
        b: a * scale,
        c: a * scale * scale,
    }
}

/// Returns a 40-byte struct through a hidden pointer everywhere.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_make_big(seed: i32) -> Big {
    let mut v = [0i64; 5];
    for (index, value) in (0i64..).zip(v.iter_mut()) {
        *value = (i64::from(seed) + index) * 0x1_0000_0001;
    }
    Big { v }
}

/// Returns a 16-byte struct: `XMM0` and `RAX` on SysV, through a hidden
/// pointer on Windows.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_make_mixed(d: f64, i: i32) -> Mixed {
    Mixed {
        d: d * 2.0,
        i: i + 1,
    }
}

/// Returns two floats: `XMM0` on SysV, `RAX` on Microsoft x64, `EDX:EAX` on
/// `x86`.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_make_vec2(x: f32, y: f32) -> Vec2 {
    Vec2 { x: y, y: x }
}

/// `stdcall` with a struct argument and a struct returned through a hidden
/// pointer: the callee pops all of it.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "stdcall" fn fixture_stdcall_struct(triple: Triple, scale: i32) -> Big {
    Big {
        v: [
            i64::from(triple.a),
            i64::from(triple.b),
            i64::from(triple.c),
            i64::from(scale),
            i64::from(triple.a) * i64::from(scale),
        ],
    }
}

unsafe extern "C" {
    /// The C library's `sprintf`, the variadic function the tests call.
    fn sprintf(buffer: *mut u8, format: *const u8, ...) -> i32;
}

/// Output buffer of the variadic `sprintf` calls, written only by them.
struct Text(std::cell::UnsafeCell<[u8; 64]>);

// SAFETY: the fixture itself never touches the buffer; only remote calls
// write it, and the parent reads it outside a call.
unsafe impl Sync for Text {}

/// The `sprintf` output buffer.
static TEXT: Text = Text(std::cell::UnsafeCell::new([0; 64]));

/// The `sprintf` format: an `int`, a `double`, a string and a `double`.
static FORMAT: [u8; 16] = *b"%d|%.3f|%s|%.2f\0";

/// The string argument of the `sprintf` calls.
static TAIL: [u8; 5] = *b"tail\0";

/// Safe-point hits of the full-`x87`-stack spin loop.
#[cfg(all(windows, target_arch = "x86"))]
static X87_TICKS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Spin-loop rounds whose own `x87` values did not come back intact.
#[cfg(all(windows, target_arch = "x86"))]
static X87_BROKEN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Safe point reached with all eight `x87` registers in use, as in the middle
/// of an `x87` computation. It touches no floating-point state itself (a
/// 32-bit atomic is a `lock xadd`).
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_x87_point() {
    X87_TICKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Returns `value * 1.5` as an integer, through a `double` that
/// `fixture_x87_scale` returns in `ST0`. On a full `x87` stack that load
/// overflows into the NaN indefinite, and the result becomes 0.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_x87_user(value: u32) -> u32 {
    let scale: extern "C" fn(u32) -> f64 = std::hint::black_box(fixture_x87_scale);
    scale(value) as u32
}

/// Scales an integer; the `double` result is returned in `ST0`.
#[cfg(all(windows, target_arch = "x86"))]
#[inline(never)]
extern "C" fn fixture_x87_scale(value: u32) -> f64 {
    f64::from(value) * 1.5
}

/// Number of spin-loop rounds whose `x87` values were lost.
#[cfg(all(windows, target_arch = "x86"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_x87_broken() -> u32 {
    X87_BROKEN.load(std::sync::atomic::Ordering::Relaxed)
}

/// Loads eight `x87` values, calls the safe point with all of them on the
/// stack, then sums them. A round whose sum is not 8 lost its values to a
/// call that did not restore the thread's `x87` stack.
#[cfg(all(windows, target_arch = "x86"))]
fn spin_with_a_full_x87_stack() -> ! {
    loop {
        let mut sum = 0f64;
        // SAFETY: the block pushes eight values and pops them all, so the
        // `x87` stack is empty on entry and exit as `clobber_abi("C")`
        // requires; `fixture_x87_point` does not touch `x87` state; `EDI` is
        // callee-saved, so it still holds the address of `sum` after the call.
        unsafe {
            core::arch::asm!(
                "fld1", "fld1", "fld1", "fld1", "fld1", "fld1", "fld1", "fld1",
                "call {point}",
                "faddp", "faddp", "faddp", "faddp", "faddp", "faddp", "faddp",
                "fstpl (%edi)",
                point = sym fixture_x87_point,
                in("edi") &raw mut sum,
                clobber_abi("C"),
                options(att_syntax),
            );
        }
        if sum != 8.0 {
            X87_BROKEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Converts a function or static address to a numeric target address.
fn address_of(pointer: *const ()) -> u64 {
    pointer as u64
}

fn main() {
    // Opt-in: arm the non-resolving SIGSEGV handler for the wedge test.
    #[cfg(target_os = "linux")]
    if std::env::var_os("MEMDIVER_CALL_FIXTURE_WEDGE").is_some() {
        // SAFETY: a zeroed `sigaction` with an empty mask installs
        // `swallow_segv` for `SIGSEGV`; all arguments are valid.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = swallow_segv as *const () as usize;
            libc::sigemptyset(&mut action.sa_mask);
            action.sa_flags = 0;
            libc::sigaction(libc::SIGSEGV, &action, std::ptr::null_mut());
        }
    }

    #[allow(unused_mut)] // mutated only on Windows x86
    let mut ready = format!(
        "READY pid={} add={:#x} mix={:#x} store={:#x} ping={:#x} flag={:#x} exit={:#x} buffer={:#x} data={:#x}",
        std::process::id(),
        address_of(fixture_add as *const ()),
        address_of(fixture_mix as *const ()),
        address_of(fixture_store as *const ()),
        address_of(fixture_ping as *const ()),
        address_of(fixture_flag as *const ()),
        address_of(fixture_exit as *const ()),
        address_of(std::ptr::addr_of!(BUFFER).cast()),
        address_of(std::ptr::addr_of!(FIXTURE_DATA).cast()),
    );
    {
        use std::fmt::Write as _;
        let _ = write!(ready, " tick={:#x}", address_of(fixture_tick as *const ()),);
        let _ = write!(
            ready,
            " fmix={:#x} fhalf={:#x}",
            address_of(fixture_fmix as *const ()),
            address_of(fixture_fhalf as *const ()),
        );
    }
    {
        use std::fmt::Write as _;
        let _ = write!(
            ready,
            " smix={:#x} sspill={:#x} spair={:#x} striple={:#x} sbig={:#x} smixed={:#x} svec2={:#x}",
            address_of(fixture_struct_mix as *const ()),
            address_of(fixture_struct_spill as *const ()),
            address_of(fixture_make_pair as *const ()),
            address_of(fixture_make_triple as *const ()),
            address_of(fixture_make_big as *const ()),
            address_of(fixture_make_mixed as *const ()),
            address_of(fixture_make_vec2 as *const ()),
        );
        let _ = write!(
            ready,
            " sprintf={:#x} text={:#x} format={:#x} tail={:#x}",
            address_of(sprintf as *const ()),
            address_of(TEXT.0.get().cast_const().cast()),
            address_of(FORMAT.as_ptr().cast()),
            address_of(TAIL.as_ptr().cast()),
        );
    }
    #[cfg(target_os = "linux")]
    {
        use std::fmt::Write as _;
        let _ = write!(
            ready,
            " wedge={:#x}",
            address_of(fixture_wedge as *const ())
        );
    }
    #[cfg(windows)]
    {
        use std::fmt::Write as _;
        let _ = write!(
            ready,
            " exit_thread={:#x}",
            address_of(fixture_exit_thread as *const ()),
        );
    }
    #[cfg(all(windows, target_arch = "x86"))]
    {
        use std::fmt::Write as _;
        let _ = write!(
            ready,
            " stdcall={:#x} fastcall={:#x} thiscall={:#x}",
            address_of(fixture_stdcall_add as *const ()),
            address_of(fixture_fastcall_add as *const ()),
            address_of(fixture_thiscall_add as *const ()),
        );
        let _ = write!(
            ready,
            " add64={:#x} mix64={:#x} stdcall64={:#x} thiscall64={:#x}",
            address_of(fixture_add64 as *const ()),
            address_of(fixture_mix64 as *const ()),
            address_of(fixture_stdcall64 as *const ()),
            address_of(fixture_thiscall64 as *const ()),
        );
        let _ = write!(
            ready,
            " ffast={:#x} fthis={:#x} fstd={:#x}",
            address_of(fixture_fastcall_float as *const ()),
            address_of(fixture_thiscall_float as *const ()),
            address_of(fixture_stdcall_float as *const ()),
        );
        let _ = write!(
            ready,
            " x87point={:#x} x87user={:#x} x87broken={:#x}",
            address_of(fixture_x87_point as *const ()),
            address_of(fixture_x87_user as *const ()),
            address_of(fixture_x87_broken as *const ()),
        );
        let _ = write!(
            ready,
            " sstd={:#x}",
            address_of(fixture_stdcall_struct as *const ()),
        );
    }

    println!("{ready}");
    io::stdout().flush().expect("flush READY");

    if std::env::var_os("MEMDIVER_CALL_FIXTURE_SPIN_ADD").is_some() {
        // Tight loop around one deterministic function: the native regression
        // test for the `function == saved.rip` guard needs the thread to be
        // interrupted at that function's entry.
        loop {
            std::hint::black_box(fixture_add(2, 3));
        }
    }

    #[cfg(all(windows, target_arch = "x86"))]
    if std::env::var_os("MEMDIVER_CALL_FIXTURE_X87_SPIN").is_some() {
        spin_with_a_full_x87_stack();
    }

    if std::env::var_os("MEMDIVER_CALL_FIXTURE_SPIN").is_some() {
        loop {
            std::hint::black_box(fixture_tick());
        }
    }

    let stdin = io::stdin();
    let mut line = String::new();
    let mut consecutive_empty_reads = 0u32;
    loop {
        line.clear();
        match stdin.read_line(&mut line) {
            // A remote call can interrupt the blocked `read(2)`. The kernel
            // returns an error or zero bytes, so ignore both and try again.
            Ok(0) => {
                consecutive_empty_reads = consecutive_empty_reads.saturating_add(1);
                if consecutive_empty_reads >= 3 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(_) => {
                consecutive_empty_reads = 0;
                let command = line.trim();
                if command == "PING" {
                    println!("PONG");
                    let _ = io::stdout().flush();
                } else if command == "STOP" {
                    break;
                }
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
