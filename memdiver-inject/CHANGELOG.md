# Changelog

All notable changes to `memdiver-inject` are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.1] - 2026-12-14

### Changed

- Import parsing finds the NUL that ends each DLL and symbol name 16 bytes at
  a time with `wide::u8x16` and searches the last 0 to 15 bytes scalarly. The
  bounds, missing-terminator and UTF-8 errors are unchanged, and UTF-8 is
  still validated only before the terminator. `import_plan` took about 9-11%
  less time on two valid synthetic inputs (see `docs/simd.md`).
- New direct dependency `wide` 1.8 (MSRV 1.90). `memdiver` 0.6.1 already uses
  it, so Cargo resolves a single copy.
- Raise the `memdiver` and `memdiver-image` dependency floors from 0.6.0 to
  0.6.1 and require `memdiver-call` and `memdiver-inject-sys` 0.6.1. The
  public API and the MSRV (Rust 1.92) are unchanged.

## [0.6.0] - 2026-12-09

### Changed

- Upgrade the `memdiver` and `memdiver-image` dependencies from 0.5 to 0.6.0,
  and `memdiver-call` and `memdiver-inject-sys` to 0.6.0. Consumers must also
  move to `memdiver` 0.6. No source changes were needed; the public API and
  MSRV (Rust 1.92) are unchanged.

## [0.5.0] - 2026-12-06

### Changed

- Upgrade the `memdiver` and `memdiver-image` dependencies from 0.4 to 0.5.0
  and `memdiver-call` to 0.5.0. `Error::Pe` carries `memdiver_image::PeError`,
  which is `#[non_exhaustive]` in 0.5 and has the new `BadRelocations` and
  `CannotRelocate` variants; the injector never produces them, but a `match` on
  the inner `PeError` needs a wildcard arm. Consumers must also move to
  `memdiver` 0.5.
- The MSRV is now Rust 1.92, which `memdiver` 0.5 requires.

## [0.4.0] - 2026-11-30

Initial release: the home of PE manual mapping and DLL injection mechanics
(ported from Grimoire's injector; the parity contract is
`docs/inject-design.md` and `reports/inj-i1-design/parity.md`).

### Added

- `Injector`: `inject` with `Method::LoadLibrary` and `Method::ManualMap`,
  `Execution::RemoteThread` and (i686 only) `Execution::HijackThread`,
  the design's x64 report matrix, `mapping_exists`, and the source's
  rejection and failure-path behaviour (parity list section 5).
- The pure mapping core (`MappedImage`, `import_plan`, `section_protection`,
  `build_entry_stub`/`build_entry_stub_x64`): PE32 i386 and PE32+ amd64
  with the recorded bitness rules (DL-005/DL-006).
- `wine`: the native Linux -> 32-bit Windows PE under Wine path
  (`WineInjector` with `load_library`, `manual_map`, `resolve_export`),
  driven through `memdiver-call`'s wine32 mechanism at a caller-supplied
  safe point (DL-010 records the mechanism adaptations; the opt-in
  `memdiver-inject-tests` `wine32-tests` suite proves it end to end).
- `InjectError`/`ExecutionError` with the source's stable report codes and
  the composite-cause policy.

[0.4.0]: https://github.com/mztikk/memdiver-call/releases/tag/memdiver-inject-0.4.0
