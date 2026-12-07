# Review: call-structs-variadic
Diff SHA-256: cbb135cf19a45bed57b5545fc740f02f75cca3ae506869f16b02ee6279198b77
Review rounds: 2 of 5
Verdict: APPROVED
Reviewer: Claude Code read-only reviewer agent (Read, Grep, Glob only) following `.claude/agents/extraction-reviewer.md`.
Findings:
- MINOR memdiver-call-sys/src/x86_args.rs returns_in_memory - an x86 struct of 1, 2, 4 or 8 bytes is read from EDX:EAX by size (MSVC); MinGW GCC returns some of them in memory (e.g. a 3- or 6-byte array field), which a scalar-field layout cannot express - disposition: fixed (documented as unsupported in the README structs section, CallOptions::with_struct_return, LocalFunction::with_struct_return and DL-016 item 5)
- MINOR memdiver-call/README.md - the Wine table rows and the structs section said the copies and buffers live below the frame; they live in the call frame above the return address and the stack arguments - disposition: fixed (wording)
- MINOR memdiver-call-sys/src/local.rs x86 thunk::invoke call - the SAFETY comment did not restate that `result` is the declared struct size or empty - disposition: fixed (clause added)
Round 2 verified the three fixes and found nothing new.
