# Changelog

All notable changes to `memdiver-inject-sys` are documented here. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.1] - 2026-12-14

### Changed

- Raise the `memdiver` dependency floor from 0.6.0 to 0.6.1. No source changes
  were needed; the public API and the MSRV (Rust 1.92) are unchanged.

## [0.6.0] - 2026-12-09

### Changed

- Upgrade `memdiver` from 0.5 to 0.6.0 and `windows-sys` from 0.59 to 0.101.0.
  Consumers must also move to `memdiver` 0.6. No source changes were needed;
  the public API and MSRV (Rust 1.92) are unchanged.

## [0.5.0] - 2026-12-06

### Changed

- Upgrade the `memdiver` dependency from 0.4 to 0.5.0. Consumers must also move
  to `memdiver` 0.5.
- The `windows-sys` 0.59 dependency now declares `Win32_Security` (needed by
  `CreateRemoteThread` and `CreateFileW`) and `Win32_System_Kernel` (needed by
  `CONTEXT`, `GetThreadContext` and `SetThreadContext`) on every Windows target.
  Both used to arrive only through `memdiver` 0.4's own `windows-sys` 0.59;
  `memdiver` 0.5 uses 0.61, so without them the crate does not build for
  Windows on its own.
- The MSRV is now Rust 1.92, which `memdiver` 0.5 requires.

## [0.4.0] - 2026-11-30

Initial release: the unsafe platform mechanism behind `memdiver-inject`
(ported from Grimoire's injector).

### Added

- The injection mechanism: `InjectorHandle` thread control
  (`remote_thread`, `hijack_thread`) and `build_hijack_trampoline`, the
  local-loader import helpers (`load_library_local`,
  `get_proc_address_name`/`_ordinal`), file identity checks and the explicit
  `FlushInstructionCache` call (GAPS-001). All FFI lives here with
  `// SAFETY:` comments; all remote memory goes through `memdiver`.

[0.4.0]: https://github.com/mztikk/memdiver-call/releases/tag/memdiver-inject-sys-0.4.0
