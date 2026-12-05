# Undispatched exceptions during a held remote call (Wine)

Status: the **precise fast-fail** below is shipped. The **hand-back-and-retry**
design in the second half is **deferred**, recorded here as a reference in case
a future caller needs a remote call to *succeed* even when the called code
raises an exception while the thread is held.

## Symptom

A remote call into a Wine-hosted client intermittently fails with
`CallStatus::Signal(11)` (SIGSEGV). It happens only *after* a tool has
installed hooks in the client, and only for calls whose target code raises a
Windows exception. The same call passes before the hooks are installed, and a
call that raises no exception passes either way.

The observed trigger in the field was a game's sound library (Miles) naming its
new stream thread right after `ShenlongInitialize` — i.e. a `RaiseException`
during init — which is why it looked timing-dependent.

## Root cause

The Linux backend holds the target thread for the whole call:
`attach_thread` (`memdiver-call-sys/src/linux.rs`) takes it with
`PTRACE_SEIZE` + `PTRACE_INTERRUPT` and keeps it through redirect → run →
return-breakpoint → restore → detach. A Linux thread has exactly one ptracer.

Once a tool reads a thread's context under Wine — for example a hook installer
that suspends each thread and calls `GetThreadContext` — Wine's server starts
servicing that thread through its own `ptrace`. From then on, dispatching a
Windows exception on that thread needs the server to `ptrace`-attach it. On a
32-bit target this needs no debug-register access at all: any cross-thread
`GetThreadContext` is enough, and the asymmetry with 64-bit is what makes the
crash 32-bit-specific (see [Reproduction](#reproduction-regression-tests)).

During our call the thread is already seized by us, so the server's attach
fails. Wine dispatches the exception with empty thread state, the thread
faults, and it keeps faulting. The wait loop in `wait_for_breakpoint` forwards
the signal (`PTRACE_CONT` with the signal) and re-waits, up to
`MAX_SIGNAL_STOPS` (1024) times, then returns `CallFailed(Signal(11))`.

Before the hooks exist there is no server-managed debug state, so Wine
dispatches the exception in-process and our hold is harmless. That is why it is
init-gated and looked intermittent.

This was a deliberate v1 signal policy (`docs/investigation.md` §5.5: forward
non-breakpoint signals, report the call as failed if the target dies). It did
not anticipate a *cooperating* runtime that needs `ptrace` of its own.

Both backends share the failure point: the native 64-bit path
(`linux::run` → `execute` → `wait_for_breakpoint`) and the Wine 32-bit path
(`wine32::run` → `wait_for_breakpoint`). A 64-bit Windows game under Wine is a
native Linux `x86_64` process, so it uses the native path; the 32-bit path is
used for 32-bit PEs. The fix location is the shared `wait_for_breakpoint`.

## Shipped fix — precise fast-fail

`wait_for_breakpoint` now distinguishes a *fault* signal
(`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`) that keeps recurring **unchanged** from an
ordinary forwarded signal. A `FaultTracker` counts consecutive identical
`(signal, rip, fault address)` stops; after `MAX_FAULT_REPEATS` (16) the call
fails with the new `CallStatus::UndispatchedException(signal)` instead of
grinding to `MAX_SIGNAL_STOPS` and returning a bare `Signal`.

The faulting address is part of the identity for a reason. A fault the target
*resolves* makes progress, but not always by advancing `rip`: a probe loop that
re-executes one instruction — a `__chkstk` stack probe, or any demand-commit /
guard-page / write-barrier scheme — faults repeatedly at a *fixed* instruction
while the faulting *address* walks forward, each fault committed in-process by
the runtime with no non-fault stop in between to reset the run. Keying on `rip`
alone would mistake that for a wedged exception and wrongly fail a call that
commits 17+ pages at once. Keying on the address as well, the distinction keeps
this sound:

* A fault the target *resolves* advances either `rip` or the faulting address
  within a delivery or two, so the run of identical stops breaks and the count
  resets — the call proceeds exactly as before.
* A fault that *kills* the target is reported as `Exited` as before (the next
  wait is `WIFSIGNALED`).
* Only a fault wedged at one instruction *and* one address — the
  undispatched-exception signature, including Wine's empty-state dispatch that
  re-derefs the same bad pointer — is converted, and faster.
* Any fault loop whose instruction or address advances still falls back to the
  `MAX_SIGNAL_STOPS` cap and a generic `Signal`, exactly as before this change,
  so termination is still guaranteed and no working call is narrowed.

On this failure the call is abandoned: the saved registers, FP state and debug
registers are restored and the thread is detached with signal 0, putting it
back where it was interrupted. The pending fault is discarded rather than
delivered (`deliver_on_detach` returns 0 for this status), because delivering
it would re-fault the thread we just reset. The callee's own memory side
effects before the fault cannot be undone — that is inherent to any failed
call and already documented on `RemoteCaller::call`.

The new status carries the signal and, in its `Display`, names the Wine cause
and the workaround: **issue the call before the client installs its hooks, or
from a thread the runtime is not servicing.** It is added to both
`memdiver_call_sys::CallStatus` and `memdiver_call::CallStatus` (both
`#[non_exhaustive]`, so this is an additive change).

What the fast-fail does **not** do: it does not make such a call *succeed*. If a
caller ever needs a remote call to run to completion even though the called
code raises an exception while the thread is held, that requires the deferred
design below.

## Reproduction (regression tests)

Two regression tests guard this fix; both live in `memdiver-call-tests`.

* **Native, always-on** (`tests/remote_call.rs`,
  `a_held_fault_loop_fails_as_undispatched_exception`, Linux only). The fixture
  arms a `SIGSEGV` handler that returns without resolving the fault and exposes
  `fixture_wedge`, a null read. A remote call into it re-faults at one
  instruction and address forever — the undispatched-exception signature with no
  Wine — and must come back as `UndispatchedException(SIGSEGV)`; the target then
  resumes (a following `PING` is answered). Deterministic, no Wine needed.
* **Faithful, opt-in** (`tests/wine32.rs`, `feature = "wine32-tests"`). A 32-bit
  PE (`memdiver-call-wine-exc-fixture`, which pulls `hookrys`) raises a *handled*
  access violation (a guard page plus a vectored handler that commits it).
  Without a hook the held call returns the sentinel; with a `hookrys` `Redirect`
  detour installed from another thread first, the held call wedges and returns
  `UndispatchedException(SIGSEGV)`.

What building the reproduction established, on Wine 11.x:

* **The crash is specific to 32-bit (i686) Wine PEs.** The identical fixture and
  call on a 64-bit PE (the native path) return normally whatever the hook does.
  On 64-bit Wine a thread's own exception is dispatched from the in-process
  signal frame, so our exclusive `ptrace` hold never collides; the 32-bit path
  routes the thread's context through the wineserver, which is where the hold
  conflicts. This matches the field report, whose target was a 32-bit game.
* **The trigger bar is low.** `hookrys`'s default `Redirect` policy is enough:
  its benign `SuspendThread` + `GetThreadContext` on the main thread during
  install flips the 32-bit thread into server-serviced state. A detour library
  need not touch debug registers (hookrys does not) to provoke the wedge. An
  explicit `GetThreadContext(CONTEXT_DEBUG_REGISTERS)` read and a
  `SetThreadContext` hardware breakpoint reproduce it too, but are not required.

## Deferred design — hand the thread back to Wine and retry

The only way to let Wine dispatch the exception is to stop being the thread's
ptracer for the duration of the dispatch, then resume the call. This was
considered and deferred because it is racy by this crate's standards and cannot
be reproduced or verified in this repo's Wine harness (it needs the
hook-induced "Wine manages debug regs via ptrace" state plus an
exception-raising call, and the behavior is Wine-version dependent). It is
written down here so a future implementer starts from the analysis, not from
scratch.

### Shape

Make it **opt-in** via a new `CallOptions` flag (for example
`with_wine_exception_handoff(true)`), off by default, so native non-Wine
callers keep the current, sound behavior. Only a caller that knowingly targets
a hooked Wine client turns it on.

In `wait_for_breakpoint`, when `FaultTracker` reports a wedged fault *and* the
hand-off is enabled, instead of failing:

1. `PTRACE_DETACH` the thread, delivering the fault signal, so Wine's server
   can `ptrace`-attach it and dispatch the exception. The thread keeps running
   our redirected call; our hardware return-breakpoint stays armed in its debug
   registers.
2. Wait for Wine to dispatch and resolve the exception. There is no clean event
   to wait on from outside the ptrace relationship, so this is a bounded
   sleep/poll — a heuristic, not a signal.
3. `PTRACE_SEIZE` + `PTRACE_INTERRUPT` to re-attach, re-read the thread state,
   and resume waiting for the return-breakpoint. Re-arm the breakpoint if it
   was lost.
4. Bound the number of hand-offs per call; on exhaustion fall back to
   `UndispatchedException`.

### Why it is unsound as described (the hard parts)

* **Return-while-detached.** The whole mechanism relies on holding the thread
  continuously so the saved state can be restored the instant the callee
  returns to our breakpoint. While detached we cannot observe the return. In
  practice the callee must finish dispatching its own exception before it can
  run on and return, so the window is small — but it is not provably closed,
  especially if the exception is near the callee's return.
* **Debug-register clobber.** Our return-breakpoint lives in the thread's debug
  registers, which we set behind Wine's back via raw `ptrace`. When Wine's
  server does its context save/restore around the exception, it may overwrite
  the debug registers with its own cached (likely all-zero) set, dropping our
  breakpoint. Whether it does is Wine-version dependent. If it does, after
  re-attach we must detect that the breakpoint is gone and either re-arm it (if
  the callee has not yet returned) or detect that the callee already returned
  (RIP at the saved interrupted instruction, RSP above the frame) and treat
  that as completion.
* **Re-seize timing.** Detach too briefly and Wine's server never gets its turn
  to attach (we are back to blocking it). Sleep too long and the callee may run
  past our breakpoint into the original code with our fake frame still in play —
  catastrophic, because the original register state is only restored by us.

### What a sound version probably needs

* A completion signal that survives a detach — e.g. a return address pointing
  at a guarded (non-executable) page so the return itself faults predictably,
  rather than a hardware breakpoint Wine can clear. This trades one fault for
  another but one we fully control. (The crate's current rule is "never write
  to target code"; a guard-page return address does not write code, but it does
  change the completion mechanism.)
* Or genuine cooperation with Wine's debugger protocol instead of raw `ptrace`
  — effectively a second backend, out of scope for v1.

### Verification

This cannot be verified in-repo. A faithful regression needs a live Wine
process forced into the server-managed-debug-register state (an auxiliary
process doing suspend + `GetThreadContext(CONTEXT_DEBUG_REGISTERS)` on the
target thread) and a fixture function that raises and handles a Windows
exception mid-call, pinned to a known Wine version. The realistic path is: ship
the opt-in flag and have the downstream consumer (Runeforge) verify against the
real target, treating the feature as experimental until it has.

## Pointers

* `memdiver-call-sys/src/linux.rs` — `wait_for_breakpoint`, `FaultTracker`,
  `is_fault_signal`, `MAX_FAULT_REPEATS`, `deliver_on_detach`.
* `memdiver-call-sys/src/error.rs` and `memdiver-call/src/error.rs` —
  `CallStatus::UndispatchedException` and its mapping.
* `docs/investigation.md` §5.5 — the original v1 signal policy this refines.
