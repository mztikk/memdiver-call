# Changelog

All notable changes to `memdiver-inject-sys` are documented here. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
