//! Windows PE fixture for the Wine undispatched-exception regression test.
//!
//! The field crash the regression guards is a 32-bit game under Wine, hooked by
//! an in-process library, whose remote-called thread raises a Windows exception
//! that Wine can no longer dispatch while the caller holds the thread. This
//! fixture reproduces that faithfully:
//!
//! * `raise_exc` reads a one-page `PAGE_NOACCESS` region, raising an access
//!   violation that an installed vectored handler resolves -- a *handled*
//!   Windows exception, like the one a sound library raises and catches.
//! * With `FIXTURE_HOOK` set, an installer thread installs a `hookrys` detour
//!   with the default `Redirect` policy, which suspends the main thread and
//!   reads its context. On 32-bit Wine that makes the wineserver service the
//!   thread through `ptrace` thereafter, so a later exception on a thread held
//!   by the caller's remote call cannot be dispatched and faults in a loop.
//!
//! The `READY` line reports the process bitness, `raise_exc`, and the safe
//! point the 32-bit Wine caller breakpoints. The process is only meaningful as
//! a Windows PE run under Wine; see `tests/wine32.rs`.

#[cfg(windows)]
mod imp {
    use std::io::{self, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    use hookrys::{Hook, keep_alive};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        AddVectoredExceptionHandler, EXCEPTION_POINTERS,
    };
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc, VirtualProtect,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    /// Published gateway address of the detoured function.
    static ORIGINAL: AtomicUsize = AtomicUsize::new(0);

    /// Installer progress: 0 = pending, 1 = hook installed, 2 = install failed.
    static INSTALLED: AtomicUsize = AtomicUsize::new(0);

    /// Base of the one-page `PAGE_NOACCESS` guard region.
    static GUARD: AtomicUsize = AtomicUsize::new(0);

    /// Counter advanced by the safe point.
    static TICK: AtomicUsize = AtomicUsize::new(0);

    /// Windows access-violation status code.
    const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
    /// Vectored-handler verdict: resume the faulting instruction.
    const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
    /// Vectored-handler verdict: let other handlers run.
    const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
    /// Guard-region size.
    const PAGE: usize = 0x1000;

    /// The function `hookrys` detours. The main thread never executes it; it
    /// only needs a prologue for the detour to steal.
    #[unsafe(no_mangle)]
    #[inline(never)]
    extern "C" fn hook_target(x: u64) -> u64 {
        std::hint::black_box(x).wrapping_add(1)
    }

    /// Detour body; forwards to the published gateway.
    extern "C" fn hook_detour(x: u64) -> u64 {
        let address = ORIGINAL.load(Ordering::Acquire);
        if address == 0 {
            return x;
        }
        // SAFETY: `install_with` publishes a gateway with `hook_target`'s exact
        // signature; transmuting the address back to that fn pointer is sound.
        let original: extern "C" fn(u64) -> u64 = unsafe { std::mem::transmute(address) };
        original(x)
    }

    /// Resolves the guard-page access violation by making the page readable and
    /// resuming, modelling a sound library's handled exception.
    unsafe extern "system" fn vectored_handler(info: *mut EXCEPTION_POINTERS) -> i32 {
        // SAFETY: Wine passes a valid `EXCEPTION_POINTERS`; the record pointer
        // is checked before use.
        let record = unsafe { (*info).ExceptionRecord };
        if record.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        // SAFETY: `record` is non-null and points at the raised exception.
        let code = unsafe { (*record).ExceptionCode } as u32;
        let guard = GUARD.load(Ordering::Acquire);
        if code == STATUS_ACCESS_VIOLATION && guard != 0 {
            let mut old = 0u32;
            // SAFETY: `guard` is our one reserved page; making it readable
            // resolves the fault so the interrupted read succeeds on re-run.
            unsafe {
                VirtualProtect(guard as *mut _, PAGE, PAGE_READWRITE, &mut old);
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        EXCEPTION_CONTINUE_SEARCH
    }

    /// Reads the guard page, raising a handled access violation, and returns a
    /// recognisable value.
    ///
    /// The caller runs this through the held main thread. The read faults; with
    /// the thread free, Wine dispatches the exception to `vectored_handler`,
    /// which makes the page readable, and the read then succeeds.
    #[unsafe(no_mangle)]
    #[inline(never)]
    extern "C" fn raise_exc() -> u64 {
        let guard = GUARD.load(Ordering::Acquire);
        let mut old = 0u32;
        // SAFETY: `guard` is our reserved page; re-arming it to `PAGE_NOACCESS`
        // and reading one byte is what raises the handled access violation.
        unsafe {
            VirtualProtect(guard as *mut _, PAGE, PAGE_NOACCESS, &mut old);
            let value = std::ptr::read_volatile(guard as *const u8);
            u64::from(value) | 0xC0DE_0000
        }
    }

    /// The Wine 32-bit safe point: the spin loop calls it repeatedly, so a
    /// hardware breakpoint on its entry fires promptly while in 32-bit code.
    #[unsafe(no_mangle)]
    #[inline(never)]
    extern "C" fn safe_point() -> u64 {
        TICK.fetch_add(1, Ordering::Relaxed) as u64
    }

    /// Converts a function address to a numeric target address.
    fn address_of(pointer: *const ()) -> u64 {
        pointer as u64
    }

    /// Runs the fixture: optionally install the hook, announce `READY`, spin.
    pub(crate) fn run() {
        let hook = std::env::var_os("FIXTURE_HOOK").is_some();
        let raise = address_of(raise_exc as *const ());
        let safe = address_of(safe_point as *const ());
        // Keep the detour target from being eliminated.
        let _ = address_of(hook_target as *const ());

        // Reserve the guard region and install the resolving handler.
        // SAFETY: `VirtualAlloc` and `AddVectoredExceptionHandler` are called
        // with valid arguments; the results are checked.
        unsafe {
            let base = VirtualAlloc(
                std::ptr::null(),
                PAGE,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_NOACCESS,
            );
            assert!(!base.is_null(), "VirtualAlloc guard page");
            GUARD.store(base as usize, Ordering::Release);
            let handle = AddVectoredExceptionHandler(1, Some(vectored_handler));
            assert!(!handle.is_null(), "AddVectoredExceptionHandler");
        }

        if hook {
            // The installer runs on its own thread so the *main* thread is the
            // one `Redirect` suspends and reads -- the thread the caller later
            // holds for the remote call.
            thread::spawn(|| {
                thread::sleep(Duration::from_millis(300));
                let installed = Hook::install_with(
                    address_of(hook_target as *const ()),
                    address_of(hook_detour as *const ()),
                    |gateway| ORIGINAL.store(gateway as usize, Ordering::Release),
                );
                match installed {
                    Ok(hook) => {
                        keep_alive(hook);
                        INSTALLED.store(1, Ordering::Release);
                    }
                    Err(_) => INSTALLED.store(2, Ordering::Release),
                }
            });
            // Spin (so `Redirect` can suspend and read this thread) until the
            // installer reports a result.
            while INSTALLED.load(Ordering::Acquire) == 0 {
                std::hint::black_box(safe_point());
            }
        }

        // SAFETY: `GetCurrentProcessId` has no preconditions.
        let pid = unsafe { GetCurrentProcessId() };
        println!(
            "READY pid={pid} bits={} raise={raise:#x} safe={safe:#x} hook={} installed={}",
            usize::BITS,
            u8::from(hook),
            INSTALLED.load(Ordering::Acquire),
        );
        let _ = io::stdout().flush();

        // The main thread is the remote-call target; spin on the safe point so
        // the Wine 32-bit caller can catch it in 32-bit code.
        loop {
            std::hint::black_box(safe_point());
        }
    }
}

#[cfg(windows)]
fn main() {
    imp::run();
}

#[cfg(not(windows))]
fn main() {
    // This fixture is only meaningful as a Windows PE run under Wine.
}
