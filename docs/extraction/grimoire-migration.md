# Grimoire migration call list

What Grimoire's injector surfaces map to in `memdiver-inject` 0.4.0, for
the owner's migration of `grimoire-loader` (the source trees are read-only
fixtures; this list is the plan's "Grimoire-migration call list"). The
behavioural contract is `docs/inject-design.md` and the parity list
`reports/inj-i1-design/parity.md`; every report code survives unchanged.

## Mechanism

| Grimoire source | memdiver-inject 0.4.0 | Notes |
| --- | --- | --- |
| `grimoire-loader/src/inject.rs::inject`/`inject_with` driving the `grimoire_injector` helper exe through umu-run | `Injector::inject` (in-process) or `wine::WineInjector` (native Linux caller) | The helper exe is no longer needed: I5 injects from native Linux through `memdiver-call`'s wine32 mechanism (design section 7). The loader keeps target selection (`discovery.rs`) and `wine_path` translation. |
| `grimoire_injector` remote-thread execution | `Execution::RemoteThread` | Identical semantics (DL-003/DL-008). |
| `grimoire_injector` i686 thread hijack | `Execution::HijackThread` | i686-only (DL-004); rejected as `Unsupported` on x64. |
| `grimoire_injector::manual_map::inject` | `Injector::inject(Method::ManualMap, ...)` / `wine::WineInjector::manual_map` | Same rejection set (parity section 4.1) and failure codes. |
| `grimoire_injector::manual_map::mapping_exists` | `Injector::mapping_exists` | Same byte-pattern scan semantics; not available on the wine path (GAPS-007). |
| `grimoire-loader` `InjectionMethod`/`ExecutionMethod` parsing | `memdiver_inject::options::{Method, Execution}` | Wire the loader's CLI parsing to these enums. |
| `InjectionRequest`/`InjectionOutcome` | `InjectOptions` + `InjectReport`/`InjectStatus` | The report carries the same stable codes (`error.code()`), and `format_module_base` reproduces the report line. |
| `win::Report::error(code, message)` codes | `InjectError::code()`/`message()` | Codes preserved verbatim (parity section 5); composite failures additionally keep both causes (`BothCauses`). |
| Local loader verification (`LoadLibraryW`/`GetProcAddress` in the helper) | `memdiver-inject-sys::{load_library_local, get_proc_address_name, get_proc_address_ordinal}` | Public in the `-sys` crate but discouraged (the flows do their own verification); keep using the safe API where possible. |

## Call-shape changes

- `Injector::inject` takes a `TrustedDll<'_>` declaration alongside
  `Method`, `Execution` and `&InjectOptions`. The trust declaration is a
  safety obligation: dependency `DllMain`s run in the injector process
  during local import resolution, so the caller asserts those DLLs are
  trusted (DL-008).
- The DLL path is a Windows-side string on every path (`wine_path` stays in
  the loader). `wine::WineInjector::manual_map` takes image bytes instead of
  a path and therefore calls `DllMain` with `lpReserved = 0` (DL-010
  item 5).
- The wine path needs a caller-supplied safe point (the address the target's
  main thread reaches regularly — the loader's per-frame tick entry is the
  intended source; GAPS-002).
- Remote calls on the wine path return `EDX:EAX` narrowed to 32 bits
  (DL-010 item 1); the loader never sees raw call results.

## Release order (DL-002)

Publish `memdiver` 0.4 (done) -> `memdiver-call-sys` 0.4 ->
`memdiver-call` 0.4 -> `memdiver-inject-sys` 0.4 -> `memdiver-inject` 0.4
(each `-sys` crate before its safe API crate). Runeforge moves to
`memdiver-call` 0.4 together with `memdiver` 0.4. Nothing is published from
the agent side.
