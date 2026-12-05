# Review: call-wine-undispatched-exception
Diff SHA-256: 58fc54bfb93b482b4bb8aeec45f24b0d610eaef5ce14425fd636e715f066e94d
Review rounds: 2 of 5
Verdict: APPROVED
Findings:
- MAJOR memdiver-call-sys/src/linux.rs (FaultTracker / wait_for_breakpoint fault branch) - the wedge detector keyed only on (signal, rip), so a progressing same-instruction probe loop (e.g. a __chkstk / demand-commit stack-growth loop: one fixed instruction, advancing fault address) was misclassified as a wedged exception, narrowing a previously working call from the 1024-forward tolerance to 16 - disposition: fixed (key is now (signal, rip, fault address), with the address read from siginfo under a confined `unsafe`; an advancing address resets the run; new test `an_advancing_fault_address_is_progress` pins it; the genuine empty-state dispatch, same rip and re-dereferenced address, still converts)
- MINOR memdiver-call-sys/src/linux.rs (FaultTracker::reset doc comment) - the comment said "any non-fault stop" resets the run, but the early-breakpoint and event-stop paths return/continue before `reset()` - disposition: fixed (comment now says "after a forwarded non-fault signal"; behavior unchanged and harmless, since those stops are at the breakpoint rip, not the fault rip)
