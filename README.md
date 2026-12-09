# memdiver-call workspace

An independent implementation of remote function calls on top of
[`memdiver`](https://crates.io/crates/memdiver): call a function inside another
local process on Linux `x86_64` and Windows `x86_64`/`x86`, in a 32- or 64-bit
Windows PE hosted by Wine, or in the calling process itself.

This repository is **not** a member of the `memdiver` workspace. It depends on
the published `memdiver = "0.6"` facade only and does not modify, fork, vendor,
or patch `memdiver`.

## Layout

```text
memdiver-call/          Safe API crate (#![forbid(unsafe_code)])
    src/lib.rs          crate docs, feature matrix, example
    src/error.rs        public Error, CallStatus, PlatformError
    src/options.rs      CallAbi, CallOptions
    src/caller.rs       RemoteCaller, pinning protocol, per-call orchestration
    src/local.rs        in-process calls (re-exports memdiver-call-sys::local)
    README.md           full feature matrix, requirements, limitations
    CHANGELOG.md
memdiver-call-sys/      Unsafe platform mechanism (all FFI lives here)
    src/linux.rs        ptrace, hardware breakpoint, save/restore/detach
    src/wine.rs         native Linux -> 32- or 64-bit Windows PE under Wine
    src/wine32.rs       the 0.5.0 32-bit interface over wine.rs
    src/local.rs        in-process call thunks (x86 and x86_64)
    src/windows.rs      CreateRemoteThread stub mechanism
    src/stub.rs         generated x64/x86 stub bytes (unit-tested on every host)
    src/frame.rs        SysV AMD64 call-frame layout (unit-tested on every host)
    src/frame_win64.rs  Microsoft x64 call-frame layout (unit-tested on every host)
    src/debug.rs        DR7 slot selection and encoding
memdiver-call-tests/    Fixture binary and end-to-end tests (publish = false)
    src/bin/memdiver-call-fixture.rs
    examples/call_fixture.rs
    tests/remote_call.rs
    tests/wine32.rs     opt-in native Linux -> Wine 32-bit suite
    tests/wine64.rs     opt-in native Linux -> Wine 64-bit suite
    tests/local_call.rs in-process calls
    tests/common/mod.rs
memdiver-inject/        Safe injection API crate (#![forbid(unsafe_code)])
    src/wine.rs         native Linux -> 32-bit Windows PE under Wine
    README.md           injection feature matrix, safety, testing
    CHANGELOG.md
memdiver-inject-sys/    Unsafe injection mechanism (all FFI lives here)
memdiver-inject-tests/  Injection fixtures and end-to-end tests (publish = false)
docs/                   Design notes, briefs, reviews, docs/extraction/ contract
```

## Quick start

```sh
cargo test --workspace
cargo run -p memdiver-call-tests --example call_fixture
```

Linux tests need permission to `ptrace` the fixture child. With Yama
`ptrace_scope = 1`, tracing a descendant is allowed for a normal user.

## Windows tests

Windows `x86_64` and `x86` tests run under Wine with a **workspace-local** Wine
prefix (ignored by Git):

```sh
WINEPREFIX="$PWD/.wine-x64" WINEDEBUG=-all \
    CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine \
    cargo test --workspace --target x86_64-pc-windows-gnu

WINEPREFIX="$PWD/.wine-wow64" WINEDEBUG=-all \
    CARGO_TARGET_I686_PC_WINDOWS_GNU_RUNNER=wine \
    cargo test --workspace --target i686-pc-windows-gnu
```

The native-Linux-to-Wine tests are opt-in because they need Wine, MinGW, and
prebuilt Windows fixtures (i686 for the 32-bit suites, `x86_64` for the 64-bit
one):

```sh
cargo build -p memdiver-call-tests --target i686-pc-windows-gnu \
    --bin memdiver-call-fixture
WINEPREFIX="$PWD/target/wine32-test-prefix" WINEDEBUG=-all \
    cargo test -p memdiver-call-tests --features wine32-tests --test wine32 \
    -- --test-threads=1

cargo build -p memdiver-inject-tests --target i686-pc-windows-gnu
WINEPREFIX="$PWD/target/wine32-test-prefix" WINEDEBUG=-all \
    cargo test -p memdiver-inject-tests --features wine32-tests --test wine32 \
    -- --test-threads=1

cargo build -p memdiver-call-tests --target x86_64-pc-windows-gnu \
    --bin memdiver-call-fixture
WINEDEBUG=-all \
    cargo test -p memdiver-call-tests --features wine64-tests --test wine64 \
    -- --test-threads=1
```

Native Windows CI runs the same Windows tests on `x86_64-pc-windows-msvc` and
`i686-pc-windows-msvc`. Wine proves the mechanism; it does not enforce Control
Flow Guard or CET, so native CI is authoritative for those mitigations.

## Quality gate

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
cargo check --workspace --all-targets --target x86_64-pc-windows-gnu
cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
cargo check --workspace --all-targets --target i686-pc-windows-gnu
cargo clippy --workspace --all-targets --target i686-pc-windows-gnu -- -D warnings
cargo package --list -p memdiver-call
cargo package --list -p memdiver-call-sys
cargo package --list -p memdiver-inject
cargo package --list -p memdiver-inject-sys

# Optional, after building the i686 fixture (see above):
WINEPREFIX="$PWD/target/wine32-test-prefix" WINEDEBUG=-all \
    cargo test -p memdiver-call-tests --features wine32-tests --test wine32 \
    -- --test-threads=1
# Optional, after building the x86_64 fixture (see above):
WINEDEBUG=-all \
    cargo test -p memdiver-call-tests --features wine64-tests --test wine64 \
    -- --test-threads=1
```

## Documentation

* [`memdiver-call/README.md`](memdiver-call/README.md) — feature matrix,
  platform permissions, safety, limitations, observability, and testing.
* [`memdiver-inject/README.md`](memdiver-inject/README.md) — injection
  feature matrix, safety, and testing.
* Rustdoc: `cargo doc --workspace --no-deps --open`.

## Design notes

* [`docs/investigation.md`](docs/investigation.md) — mechanism options,
  prototypes, and design decisions.
* [`docs/task-brief.md`](docs/task-brief.md) — the implementation brief and
  acceptance checklist.
* [`docs/code-review.md`](docs/code-review.md) — review findings, verification,
  and remediation.
* [`docs/inject-design.md`](docs/inject-design.md) — the injection design
  with the Grimoire parity list (`reports/inj-i1-design/parity.md`).
* [`docs/extraction/`](docs/extraction/) — the extraction program's contract,
  decision log (DL-001..DL-010), library gaps (GAPS-001..GAPS-007) and the
  [Grimoire migration call list](docs/extraction/grimoire-migration.md).

## License

MIT OR Apache-2.0. See [`memdiver-call/LICENSE-MIT`](memdiver-call/LICENSE-MIT)
and [`memdiver-call/LICENSE-APACHE`](memdiver-call/LICENSE-APACHE).
