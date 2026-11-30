# memdiver-inject

Safe API for PE manual mapping and DLL injection into another local process —
on Windows, and from a native Linux caller into a 32-bit Windows PE under
Wine. Part of the [`memdiver-call`](https://github.com/mztikk/memdiver-call)
workspace; the port's behavioural contract is
[`docs/inject-design.md`](../docs/inject-design.md) and the Grimoire parity
list is `reports/inj-i1-design/parity.md`. The API is not stable yet.

## Feature matrix

| Capability | Windows x86 | Windows x64 | Linux -> Wine x86 |
| --- | :---: | :---: | :---: |
| `Method::LoadLibrary` | yes | yes | yes (`wine::WineInjector::load_library`) |
| `Method::ManualMap` (imports, relocations, TLS, `DllMain`) | yes | yes | yes (`wine::WineInjector::manual_map`) |
| `Execution::RemoteThread` | yes | yes | via `memdiver-call`'s wine32 mechanism |
| `Execution::HijackThread` | yes (i686 only, DL-004) | no | no (no thread-context access, design section 7) |
| Double-injection detection (`mapping_exists`) | yes | yes | no (GAPS-007) |
| In-target export resolution (`resolve_export`, forwarders) | via local loader | via local loader | yes |
| Caller-supplied safe point | n/a | n/a | required (GAPS-002) |

Every rejection and failure-path behaviour of the source injector survives or
is listed with a reason in the parity list (section 9); decision records live
in `docs/extraction/DECISION_LOG.md` (DL-005..DL-010) and known library gaps
in `docs/extraction/LIBRARY_GAPS.md` (GAPS-001..GAPS-007).

## Safety

`memdiver-inject` carries `#![forbid(unsafe_code)]`; all FFI lives in
`memdiver-inject-sys` with `// SAFETY:` comments, and every remote memory
operation goes through `memdiver`. Errors keep the OS error code and
operation context; composite failures keep both causes. Injection is
invasive: the test suites only ever target fixture processes the tests
start themselves.

## Testing

The Windows flows are exercised end to end under headless Wine on i686 and
x86_64 (`memdiver-inject-tests`, run by the `just wine-test` recipe; the
`just check`/`just ci` gates compile and lint them and run the host tests);
the native Linux -> Wine path has the opt-in `wine32-tests` suite (needs
Wine, MinGW and prebuilt i686 fixtures — see
`memdiver-inject-tests/tests/wine32.rs`).
Wine proves the mechanism; native Windows is authoritative for Control Flow
Guard and CET.
