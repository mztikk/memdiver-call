# memdiver-call-sys

Unsafe platform mechanism behind
[`memdiver-call`](https://crates.io/crates/memdiver-call).

This crate owns every `unsafe` block of the `memdiver-call` mechanism (the
injection workspace's `unsafe` lives in `memdiver-inject-sys`):

* Linux `x86_64`: `ptrace` attach/interrupt, register and floating-point state,
  hardware execution breakpoints, red-zone-safe call frames, restore, detach.
* Windows `x86_64` and `x86`: `OpenProcess`, remote stub allocation, W^X
  protection changes, `CreateRemoteThread`, wait/exit-code checks, and
  allocation cleanup.
* Native Linux `x86_64` into a 32- or 64-bit Windows PE under Wine (`wine`,
  with the 0.5.0 `wine32` interface kept): safe-point breakpoints, the Windows
  `x86` and Microsoft x64 call frames, and the PE-image checks.
* In-process calls (`local`): the inline-assembly thunks that call a function
  of the calling process on the calling thread.
* Declared argument and return types (`Signature`): 64-bit `x86` stack
  arguments, and `float`/`double` arguments and returns through the vector
  registers or the `x87` stack, depending on the convention.
* Structs by value and variadic functions (`Prototype`, `StructLayout`,
  `StructValue`): the SysV AMD64 eightbyte classification, the Microsoft x64
  copies and hidden return pointer, and the `x86` stack copies, for every
  backend; `check_prototype` checks a request against a `Convention` before
  anything is attached.

It deliberately contains no policy of its own beyond the mechanism invariants
needed to execute a request safely (argument count, address classes, frame
bounds). The safe crate owns the public policy and maps these errors into its
public error type. Do not depend on this crate directly unless you are
implementing `memdiver-call` itself.

## Safety

The functions are unsafe platform operations. Invalid addresses, a mismatched
calling convention, or a target that exits at the wrong moment can crash or
corrupt the target. Every `unsafe` block carries a `SAFETY` comment naming the
invariant it relies on.

## Platforms

Linux `x86_64`, Windows `x86_64`, and Windows `x86`. Other hosts fail to
compile with an explicit diagnostic.

## License

MIT OR Apache-2.0.
