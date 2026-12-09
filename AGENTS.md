# AGENTS.md — memdiver-call workspace

An independent implementation of remote function calls on top of the published
[`memdiver`](https://crates.io/crates/memdiver), plus
`memdiver-inject`, the home of PE manual mapping and DLL injection mechanics.
See [`README.md`](README.md) for the feature matrix and platform requirements.

## Layout

```text
memdiver-call/          Safe API crate (#![forbid(unsafe_code)])
memdiver-call-sys/      Unsafe platform mechanism (all FFI lives here)
memdiver-call-tests/    Fixture binary and end-to-end tests (publish = false)
memdiver-inject/        Safe injection API crate (#![forbid(unsafe_code)])
memdiver-inject-sys/    Unsafe injection mechanism (thread hijack FFI)
memdiver-inject-tests/  Injection fixtures and end-to-end tests (publish = false)
docs/                   Design notes, briefs, reviews
```

## Layering and unsafe policy

* Safe API crates (`memdiver-call`, `memdiver-inject`) carry
  `#![forbid(unsafe_code)]`. All FFI and raw mechanism lives in the `-sys`
  crates. There is no third place for `unsafe`.
* Every `unsafe` block in a `-sys` crate has a `// SAFETY:` comment naming the
  invariant that makes it sound. `unsafe_op_in_unsafe_fn` is denied.
* `missing_docs = "deny"` everywhere: every public item is documented.
* No `println!`/logging in library code (examples and fixtures may print).
  No `unwrap`/`expect`/`panic!` on foreign input in library code.
* Errors keep the OS error code and operation context; composite failures keep
  both causes (see `memdiver_call::Error`).

## Dependency policy

* Depend only on the **published** `memdiver` facade (`memdiver` and, for
  injection work, `memdiver-image`). Never modify, fork, vendor, or patch
  `memdiver`.
* A temporary `[patch.crates-io]` or path override is allowed only while a
  required version is unpublished, is development-only, and is **never
  committed**. Committed manifests pin published registry versions only.
* `memdiver-call` is consumed by Runeforge; its public API changes ripple.
* Never run `cargo publish`; the owner publishes. Never add GitHub Actions
  workflows or change repository settings.

## Quality gate

Run before every commit. `just check` covers the host gate and `just ci` adds
the Windows cross-checks; the `cargo package` and Wine lines below are separate
recipes (`just package`, `just wine-test`) and are also expected green before a
release-shaped commit:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps          # RUSTDOCFLAGS="-D warnings" preferred
cargo check --workspace --all-targets --target x86_64-pc-windows-gnu
cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
cargo check --workspace --all-targets --target i686-pc-windows-gnu
cargo clippy --workspace --all-targets --target i686-pc-windows-gnu -- -D warnings
cargo package --list -p memdiver-call
cargo package --list -p memdiver-call-sys
```

Windows targets are type-checked and clippy-linted on **every** commit and
exercised under Wine (below). Linux is tested natively.

## Windows tests under Wine

Headless, workspace-local prefixes (gitignored `.wine*/`), no windows on the
owner's desktop, no mouse, no audio:

```sh
WINEPREFIX="$PWD/.wine-x64" WINEDEBUG=-all \
    CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine \
    cargo test --workspace --target x86_64-pc-windows-gnu

WINEPREFIX="$PWD/.wine-wow64" WINEDEBUG=-all \
    CARGO_TARGET_I686_PC_WINDOWS_GNU_RUNNER=wine \
    cargo test --workspace --target i686-pc-windows-gnu
```

The opt-in native-Linux-to-Wine-`x86` suite needs Wine, MinGW, and a prebuilt
i686 fixture (see `memdiver-call-tests/tests/wine32.rs`):

```sh
cargo build -p memdiver-call-tests --target i686-pc-windows-gnu --bin memdiver-call-fixture
WINEPREFIX="$PWD/target/wine32-test-prefix" WINEDEBUG=-all \
    cargo test -p memdiver-call-tests --features wine32-tests --test wine32 \
    -- --test-threads=1
```

The 64-bit counterpart needs a prebuilt `x86_64` fixture (see
`memdiver-call-tests/tests/wine64.rs`):

```sh
cargo build -p memdiver-call-tests --target x86_64-pc-windows-gnu --bin memdiver-call-fixture
WINEDEBUG=-all cargo test -p memdiver-call-tests --features wine64-tests --test wine64 \
    -- --test-threads=1
```

Wine proves the mechanism; it does not enforce Control Flow Guard or CET, so
native Windows CI is authoritative for those mitigations.

## Injection safety

Injection is invasive. Tests run **only** against fixture processes started by
the tests themselves, never against any other process. Nothing touches the
owner's running games or desktop session.
