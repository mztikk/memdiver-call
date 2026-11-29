---
name: memdiver-inject-development
description: Use when building the memdiver-inject crate.
---

# memdiver-inject build plan (plan section 1, decision A)

Repo: `~/repos/memdiver-call` (GitHub `mztikk/memdiver-call`, workspace `memdiver-call`, `memdiver-call-sys`, `memdiver-call-tests`; read its `README.md`, `docs/investigation.md`, `docs/task-brief.md`, `docs/code-review.md` first and follow its conventions: safe API crate `#![forbid(unsafe_code)]`, mechanism crate `-sys` with all FFI, `missing_docs = deny`, fixture-based end-to-end tests, Wine-based Windows tests with workspace-local prefixes). New members: `memdiver-inject` (safe API) and `memdiver-inject-sys` (unsafe mechanism), plus tests in `memdiver-call-tests` or a new `memdiver-inject-tests`. Depends on the published memdiver 0.4 (work package 1); a temporary local path override is allowed until the owner publishes.

Sources (read-only fixtures, read completely, port tests): Grimoire `~/repos/grimoire/crates/grimoire-proxy/src/bin/grimoire_injector/{main.rs,win.rs,execution.rs,manual_map.rs}` (about 2.3k LOC with tests) and `~/repos/grimoire/tools/grimoire-loader/src/inject.rs` (the launcher that runs the injector inside the Wine prefix and parses its report line). The Grimoire-specific parts stay in Grimoire: the CLI, the `GRIMOIRE_INJECTOR` report marker, client fingerprint guard (`evaluate`, `fingerprint_path`), config. The mechanism moves.

What moves:

- **Injection methods:** `LoadLibrary` (remote `LoadLibraryW` of a path written into the target) and `ManualMap` (explicit PE mapping: header and section copy, zero fill, base relocations (HIGHLOW and rejection of unknown types), import resolution, TLS, entry stub, section protections, `mapping_exists` detection of an earlier map). Preserved rejections from `manual_map.rs`: not PE32 i386 (decision on PE32+/x64: see I2), not a DLL, exception directory present, delay imports present, size over the 256 MiB budget, invalid header extent, section outside the image, missing relocations, invalid TLS.
- **Execution methods:** `RemoteThread` (`CreateRemoteThread`, 15 s load timeout) and `HijackThread` (thread hijack with a generated i686 trampoline that restores through the original EIP and uses stdcall; `confirm_trampoline_returned`, argument-in-use tracking, `CallFailure`). Keep both; keep the options and failure semantics.
- **Process/module helpers used by the injector:** module snapshot (`Module32*`), process snapshot, `QueryFullProcessImageNameW` (memdiver now covers process and module enumeration: use it), file identity checks (`GetFileInformationByHandle` on the DLL path).
- **Cleanup discipline:** the RAII guards that free remote allocations on every failure path (`manual_map.rs` guard at the end of the file), no leaked remote memory.

What it builds on instead of its own FFI: memdiver 0.4 for remote allocate/protect/query/free/read/write (`memdiver-sys` P6), `memdiver-image` for PE parsing and sections (replaces `grimoire_core::PeImage`), `memdiver-call` for calling into the target where a plain remote call is enough. Execution methods that need their own thread control stay in `memdiver-inject-sys`.

## I0 `inj-i0-setup`

Standard setup (STANDARD_RULES, review tooling, this skill, shared skills), workspace members, lints identical to `memdiver-call`, Justfile/CI conventions of the repo (the repo has no Justfile today: add one with `check`, `windows-check`, `windows-clippy`, `wine-test`, `snapshot`, `snapshot-check`, mirroring memdiver's recipe names). Decision log entry for the crate split.

## I0b `inj-i0b-memdiver-04`

Move `memdiver-call` and `memdiver-call-sys` onto published memdiver 0.4 (local path override during development only, never committed), bump to 0.4.0, fix API drift with the smallest possible changes, all existing tests pass natively and under Wine (x86_64 and i686, plus the opt-in wine32 suite if its prerequisites exist). Runeforge depends on `memdiver-call`, so this must land before the Runeforge migration. Record the owner's release order in the decision log.

## I1 `inj-i1-design`

`docs/inject-design.md`: public API sketch (`Injector`, `Method`, `Execution`, `ManualMapOptions`, `InjectReport`, typed errors), parity list of every Grimoire injector behaviour and option (`reports/inj-i1-design/parity.md`), threat/failure analysis (what can leave the target corrupted, what is retried), Wine specifics (the injector runs as a Windows exe inside the prefix today; the library must work there), and a go/no-go on the stretch goal in I5. Review focus: completeness of the parity list.

## I2 `inj-i2-mapping-core`

Pure, host-testable mapping logic in the safe crate: build the in-memory image (headers, sections, zero fill), apply relocations for a chosen base, compute import work lists, TLS, build the entry stub bytes, compute section protections. Port the pure tests of `manual_map.rs` (`maps_headers_sections_and_zero_fill`, `relocates_highlow_entries_and_rejects_unknown_types`, `rejects_unsupported_pe_features_before_mapping`, `rejects_invalid_tls_and_missing_relocations`, `entry_stub_is_bounded_i686_machine_code`) and add PE32+ (x64) support only if it can be done without weakening any rejection; record the decision (Grimoire needs PE32 only).

## I3 `inj-i3-windows-mechanism`

`memdiver-inject-sys` and the safe orchestration: remote thread and hijack execution, LoadLibrary method, import resolution against modules that are loaded in the target at the same base as locally (keep the local-load plus verify-procedure checks), apply relocations/protections through memdiver, cleanup guards, `mapping_exists`. Port `execution.rs` tests (`parses_execution_names_and_rejects_unknown_values`, `trampoline_restores_through_original_eip_and_uses_stdcall`).

## I4 `inj-i4-tests`

Fixtures: a small i686 DLL and an x86_64 DLL built in the tests (MinGW target) that export a marker and run work in `DllMain`/TLS callback; a fixture host process. End-to-end under Wine on `i686-pc-windows-gnu` (primary, Grimoire's target) and `x86_64-pc-windows-gnu`: LoadLibrary, ManualMap with imports and relocations, both execution methods, failure injection (remote allocation fails, import missing, protection change fails) proving no remote memory leaks, injecting twice detects `mapping_exists`. Record what Wine cannot prove.

## I5 `inj-i5-linux-native-wine` (stretch; only if the I1 go/no-go says yes)

Inject from a native Linux process into a Wine process using `memdiver-call`'s Wine 32-bit mechanism plus memdiver's `/proc/<pid>/mem` writes (no Windows helper exe). If memdiver-call lacks a primitive (remote allocation by calling `VirtualAlloc` in the target through `RemoteCaller::open_wine`, thread-safe safe-point selection), write the gap to `docs/extraction/LIBRARY_GAPS.md` and stop here: do not extend memdiver-call's call mechanism without the owner's decision.

## I6 `inj-i6-release-prep`

README feature matrix, rustdoc, CHANGELOG, `cargo package --list`, `docs` with warnings denied. Do not publish; prepare the release and list precisely what Grimoire's migration (work package 6) will call.