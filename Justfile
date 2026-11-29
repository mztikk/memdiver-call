set shell := ["bash", "-euo", "pipefail", "-c"]

default := "check"

# Format all crates in place.
fmt:
    cargo fmt --all

# Fail when formatting is not canonical.
fmt-check:
    cargo fmt --all -- --check

# Lint every target with warnings denied.
clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Run unit, integration, and fixture tests.
test:
    cargo test --workspace

# Run documentation tests (the examples in rustdoc comments).
doc-test:
    cargo test --workspace --doc

# Build API documentation with warnings denied.
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Everything that must pass on the host before a commit.
check: fmt-check clippy test doc-test doc

# Type-check every target of the Windows backend from a non-Windows host.
windows-check:
    cargo check --workspace --all-targets --target x86_64-pc-windows-gnu
    cargo check --workspace --all-targets --target i686-pc-windows-gnu

# Lint every target of the Windows backend from a non-Windows host.
windows-clippy:
    cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
    cargo clippy --workspace --all-targets --target i686-pc-windows-gnu -- -D warnings

# Run Windows x64 and x86 tests headless in workspace-local Wine prefixes.
wine-test:
    WINEPREFIX="$PWD/.wine-x64" WINEDEBUG=-all CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine cargo test --workspace --target x86_64-pc-windows-gnu
    WINEPREFIX="$PWD/.wine-wow64" WINEDEBUG=-all CARGO_TARGET_I686_PC_WINDOWS_GNU_RUNNER=wine cargo test --workspace --target i686-pc-windows-gnu

# The complete local gate, including the Windows cross-checks.
ci: check windows-check windows-clippy

# List the files that would be packaged for each published crate.
package:
    cargo package --list -p memdiver-call
    cargo package --list -p memdiver-call-sys

# Stage the current change and create its blocking-review snapshot.
snapshot id:
    bash scripts/review-snapshot.sh snapshot {{id}}

# Verify that the staged change equals its reviewed snapshot.
snapshot-check id:
    bash scripts/review-snapshot.sh check {{id}}
