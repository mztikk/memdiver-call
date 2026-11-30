# Parity list: Grimoire injector -> memdiver-inject

Task: `inj-i1-design` (I1). Sources (read-only fixtures):
`grimoire/crates/grimoire-proxy/src/bin/grimoire_injector/{main.rs,win.rs,execution.rs,manual_map.rs}`
and `grimoire/tools/grimoire-loader/src/inject.rs`.
Legend: **-> X** = moves to destination X (memdiver-inject = safe crate,
memdiver-inject-sys = mechanism crate, memdiver = already provided by the
published memdiver 0.4 facade, used as-is); **stays** = Grimoire-specific
policy, remains in Grimoire (with the reason); **dropped** = intentionally not
ported (with the reason). Every rejection and failure-path behaviour of the
source is listed.

## 1. main.rs (grimoire_injector CLI)

| Source item | Disposition |
|---|---|
| `InjectionMethod` enum {`LoadLibrary` default, `ManualMap`} | -> memdiver-inject `Method` (same default) |
| `InjectionMethod::parse` ("load-library"/"manual-map"; error `unknown --method {value:?}; expected load-library or manual-map`) | -> `Method::from_name`, same names and rejection (test ported) |
| `ExecutionMethod::parse`/`name` ("remote-thread"/"hijack-thread"; error `unknown --execution ...`) | -> `Execution::from_name`/`name`, same strings (test `parses_execution_names_and_rejects_unknown_values` ported) |
| `Options` struct (`pid`, `exe`, `dll`, `proxy`, `method`, `execution`) | stays: the `--exe`/`--proxy` target contract is Grimoire's loader CLI and game policy. The library API takes a pid/process, a DLL path, a `Method`, an `Execution`. |
| `parse_options` rejections: missing option, non-UTF-8 argument, `"{option} needs a value"`, unknown option, duplicate option, `--pid` parse error, `--pid must be nonzero` | stays with the CLI (Grmoire's argument surface). Zero-pid rejection has a library-level counterpart: `Injector::open(0)` fails (process open of PID 0 fails; no special case needed). Process-open failures from `Injector::open`/`new` return `InjectError` with code `open_process` (the source's `OwnedHandle::new` code) and the memdiver error as source chain. |
| CLI tests `parses_the_complete_target_contract`, `selects_manual_mapping_and_rejects_unknown_methods`, `rejects_missing_duplicate_and_unknown_options`, `rejects_a_zero_or_invalid_process_id` | dropped from the library's test set with the CLI (they test Grimoire's argument parsing, which stays in Grimoire; the enum parse/reject behaviour they cover is ported to the `Method`/`Execution` tests). |
| `GRIMOIRE_INJECTOR` report marker + JSON printing + exit code mapping | stays: Grimoire's helper/report protocol. The library returns `InjectReport`/`InjectError` values the helper can serialise with the same field semantics (status/code/message/module/target_pid). |

## 2. win.rs (orchestration, process/module helpers)

| Source item | Disposition |
|---|---|
| `Report {status, code, message, module, target_pid}`; statuses `error` / `already_loaded` / `injected`; `Report::error(code, message)`, `Report::already_loaded()` ("the selected runtime DLL is already loaded"), `success()` | -> `InjectReport` (success) + typed `InjectError` (failure). `InjectError::code()` returns the same stable code strings (see section 5) so Grimoire's loader reporting survives mechanically; `target_pid` and module base are on `InjectReport`. The success *message* construction ("LoadLibraryW returned {module} via {execution}", "manual map initialized at {module} via {execution}") stays with Grimoire's report shim (the helper formats its JSON report from the structured `InjectReport` fields; the library carries no preformatted message — its `Display` is diagnostics, not the wire format). `Report::success()` and the exit-code mapping stay with the CLI shim. |
| `inject`/`inject_inner` orchestration order: find target -> module scan (`already_loaded`) -> `proxy_already_loaded` -> `mapping_exists` -> resolve `kernel32!LoadLibraryW` -> dispatch method | -> `Injector::inject` keeps the same order minus the two Grimoire-policy checks (below). The `already_loaded` and `mapping_exists` pre-checks stay part of `inject` and short-circuit with `AlreadyLoaded`. |
| `find_target`: `wow.exe` name match, `same_file` against `--exe`, prefer `pid == options.pid` (Wine shares Unix/Windows PID), `target_ambiguous` (several processes map the same path), `target_not_found` | stays: WoW client discovery is game knowledge (the plan's ownership rule). The library opens whatever pid the caller names. The "Wine normally shares the Unix and Windows PID" comment's substance is preserved here. |
| `proxy_already_loaded` ("the client already has the dinput8 proxy loaded at {proxy:?}; choose one loading path") | stays: dinput8-proxy policy is game-specific. The mechanism it uses (module enumeration + `same_file`) is available to callers via `Injector::is_loaded(path)`/module queries. |
| `already_loaded` check (module paths + `same_file(path, options.dll)`) -> `Report::already_loaded` with `target_pid` | -> `Injector` pre-check, same outcome shape (`InjectStatus::AlreadyLoaded`). |
| `mapping_exists` check before injecting -> `already_loaded` | -> `Injector::mapping_exists(dll)` + pre-check in `inject` (same outcome). |
| `GetModuleHandleW("kernel32.dll")` + `GetProcAddress("LoadLibraryW")`; `kernel32_module` / `load_library_address` errors | -> memdiver-inject-sys local-loader helper; same errors. |
| `remote_load_library`: UTF-16 path + NUL, `path_too_long` overflow check, `VirtualAllocEx` (`remote_alloc`), `WriteProcessMemory` (`remote_write`), read-back exact verify (`remote_write_mismatch`), `executor.call(load_library, remote)`, `argument_in_use` cleanup semantics (free unless the remote thread may still use it), free after success, `exit_code == 0` -> `load_library_failed` ("LoadLibraryW returned null; the runtime was not loaded"), returns `0x%08x` module | -> `Method::LoadLibrary` implementation. Remote memory work goes through memdiver (`Process::allocate`/`write`/`read`/`Allocation::free`); the semantics above survive exactly for PE32/i386 (including: the free-on-failure rule consults the execution layer's `argument_in_use`; result formatting `0x{module:08x}`). PE32+/x64 (review MAJOR 1 residual): full-width base, `0x{base:016x}`, and the module base comes from the memdiver module lookup per parity 4.5 / design section 3. |
| `module_entries` (`Module32FirstW/NextW`, `ERROR_BAD_LENGTH` retry up to 5, `module_snapshot`/`module_snapshot_first` errors, `ModuleInfo {path, base, size}`) | -> memdiver `Process::modules()`/`module_map()` (memdiver 0.4 owns process/module enumeration per the plan). The BAD_LENGTH retry is now memdiver's implementation detail; the observable contract (path, base, size per loaded module) is preserved. Widths (review MAJOR 1): `base` is `Address`/`u64` (the source's `base as usize as u32` truncation is preserved only on the PE32/i386 path). memdiver enumeration failures are wrapped into `InjectError` with code `module_snapshot` (translation specified in section 5). |
| `module_paths` (paths only) | -> derived from memdiver `Module::path()` at call sites. |
| `process_image_name` (`QueryFullProcessImageNameW` growth loop, `MAX_WIDE_PATH` 32768, `target_path` errors) | -> memdiver `Process::exe_path()` (memdiver owns process enumeration; same observable: the target's image path). |
| `same_file` (path equality first, then `file_identity`) | -> memdiver-inject `same_file` helper (safe) over memdiver-inject-sys identity FFI. |
| `file_identity` (`CreateFileW` FILE_READ_ATTRIBUTES + full share mode + `FILE_FLAG_BACKUP_SEMANTICS`, `GetFileInformationByHandle`: volume serial + file index + size + last write; `file_identity_open`/`file_identity` errors) | -> memdiver-inject-sys (local Win32 FFI; memdiver has no file-identity API, recorded as GAPS-004 in docs/extraction/LIBRARY_GAPS.md). Tuple and comparison semantics identical. |
| `same_path`/`normalize_path` (`/` -> `\`, strip `\\?\`, lowercase) | -> same helper; identical normalisation (test-pinned). |
| `wide`/`wide_array` | -> internal helpers in memdiver-inject-sys (not public). |
| `free_remote` (`VirtualFreeEx` 0/MEM_RELEASE) | -> memdiver `Allocation::free` / RAII drop (no private wrapper). |
| `OwnedHandle` (INVALID/null checks, `CloseHandle` on drop) | -> memdiver-inject-sys (for thread/snapshot handles memdiver does not own). |
| `LOAD_TIMEOUT_MS = 15_000` | -> `Injector` option `load_timeout` with the same 15 s default (remote-thread wait and hijack completion poll share it, as in the source). |
| `last_win32_error`/`win32_error` ("Win32 error {n} ({n:#x})") | -> `InjectError` platform variants keep the raw OS code and operation (same code strings); Display keeps the numeric code (memdiver-call precedent). |

## 3. execution.rs (execution methods)

| Source item | Disposition |
|---|---|
| `ExecutionMethod` {`RemoteThread` default, `HijackThread`}, `parse`, `name` | -> `Execution` (see section 1; same defaults/names). |
| `RemoteCall` trait (`call(start, argument) -> Result<u32, CallFailure>`) | -> internal trait in memdiver-inject (not public); the manual-map path calls through it exactly like the source. |
| `CallFailure {report, argument_in_use}` | -> internal `CallFailure {error, argument_in_use}`; `argument_in_use` keeps its meaning ("the remote argument allocation may still be in use; do not free it"). |
| `RemoteExecutor::new(process, pid, method)` dispatch | -> `Injector`'s execution dispatch. |
| `remote_thread`: `CreateRemoteThread(null, 0, start=std::mem::transmute(start), argument, 0, null)`, `remote_thread` error; `WaitForSingleObject(LOAD_TIMEOUT_MS)`: `WAIT_TIMEOUT` -> `remote_thread_timeout` ("remote thread wait returned {wait:#x}; argument memory was left allocated", `argument_in_use: true`), `WAIT_FAILED`/other -> `remote_wait` (`argument_in_use: true`); `GetExitCodeThread` -> `remote_exit_code` (`argument_in_use: false`, the thread has completed); success = exit code | -> memdiver-inject-sys `remote_thread` (CreateRemoteThread is thread control, not memdiver memory work). Every error code, message, timeout value and `argument_in_use` flag preserved. The i686 stdcall one-argument thread-start contract (`extern "system"`, `ret 4` on x86) is kept and documented per architecture. |
| `hijack_thread`: thread snapshot (`CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)`, `thread_snapshot` errors); collect threads of `pid`; **first candidate** ("The initial client thread avoids Wine's internal worker threads, which can already own loader or synchronization locks needed by LoadLibraryW") -> `hijack_no_thread` if none | -> memdiver-inject-sys `hijack_thread`; comment substance kept (Wine worker-thread hazard). |
| `OpenThread(THREAD_SUSPEND_RESUME|THREAD_GET_CONTEXT|THREAD_SET_CONTEXT|THREAD_SYNCHRONIZE)`, `hijack_open_thread` | -> preserved verbatim. |
| `SuspendThread` -> previous count must be 0, else `hijack_already_suspended` ("the selected thread was already suspended; its suspension count was restored"); `hijack_suspend` on u32::MAX | -> preserved (including the suspension-count restore via the `SuspendedThread` guard). |
| `GetThreadContext(CONTEXT_CONTROL_X86)` -> `hijack_get_context`; save `original_eip` | -> preserved (i686-only; see below). |
| trampoline allocation (`VirtualAllocEx` 0x1000 RWX, `hijack_alloc`), context `[start, argument, 0, 0]` at +0x80, `write_checked` (write + read-back, `hijack_write`/`hijack_write_mismatch`), `FlushInstructionCache` (`hijack_cache_flush`) | -> memdiver-inject-sys with memdiver memory ops (allocation/write) + FlushInstructionCache FFI (see LIBRARY_GAPS.md); identical errors and layout. |
| `SetThreadContext` EIP -> trampoline (`hijack_set_context`); `ResumeThread`; on resume failure: restore original EIP while still suspended, `hijack_resume` | -> preserved verbatim (including the restore-then-error path). |
| completion poll: read `context+12 == 1` ("complete, registers restored"), result at `context+8`; read failure -> `hijack_result` ("could not read the hijack result", keep allocation, `argument_in_use: true`); `WAIT_OBJECT_0` -> `hijack_thread_exited` ("the hijacked thread exited before reporting completion", keep, true); deadline -> `hijack_timeout` ("the hijacked call did not complete; the thread remains resumed and allocations were left in place", keep, true); other wait errors -> `hijack_wait` (keep, true); 10 ms poll interval | -> preserved verbatim (codes, messages, keep/argument_in_use semantics, poll interval). |
| `confirm_trampoline_returned`: up to 1000 iterations of suspend/read EIP/resume with 1 ms sleeps; EIP outside `[code, code+len)` -> done; else `hijack_confirm_timeout` ("the thread did not leave the hijack trampoline; its allocation was retained") | -> preserved verbatim (counts, sleep, error). |
| `SuspendedThread` guard (drop resumes unless already resumed) | -> preserved. |
| `ExecutionAllocation` guard (drop frees unless `keep`) | -> preserved (over memdiver `Allocation`). |
| `build_hijack_trampoline(original_eip, context)`: `push original_eip; pushad; pushfd; mov ebx, context; mov eax,[ebx]; push [ebx+4]; call eax; mov [ebx+8],eax; popfd; popad; mov dword [context+12],1; ret` — restores through the original EIP, stdcall callee-cleanup | -> preserved byte-for-byte (test `trampoline_restores_through_original_eip_and_uses_stdcall` ported). |
| Test `parses_execution_names_and_rejects_unknown_values` | -> ported (`Execution::from_name`). |
| Test `trampoline_restores_through_original_eip_and_uses_stdcall` | -> ported byte-exact (same assertions). |
| x64 `HijackThread` | dropped: the source is i686-only (`CONTEXT_CONTROL_X86`, 32-bit trampoline). Parity preserved: x64 targets reject `HijackThread` with `Unsupported` before touching the target (new rejection, documented; nothing is silently attempted). |

## 4. manual_map.rs (PE manual mapping)

### 4.1 Rejections in `MappedImage::new` (all preserved, all before any target write)

| Source rejection | Disposition |
|---|---|
| `manual mapping requires a PE32 i386 DLL` (machine != i386) | -> preserved for PE32; extended per the I2 PE32+ decision: PE32+/AMD64 maps through the x64 path instead of being rejected (recorded in docs/inject-design.md; no rejection is weakened — non-PE32/PE32+ machines still rejected). |
| `the selected image is not a DLL` (characteristics & 0x2000 == 0) | -> preserved. |
| `exception-directory registration is unsupported` (directory 3 present) | -> preserved. |
| `delay imports are unsupported` (directory 13 present) | -> preserved. |
| `image size overflow` / `image size exceeds the manual-map budget` (size == 0 or > 256 MiB `MAX_IMAGE_BYTES`) | -> preserved (same 256 MiB budget). |
| `header size overflow`, `invalid PE header extent` (headers > size or > file len) | -> preserved. |
| `section RVA overflow` / `section loaded size overflow` / `section loaded extent overflow` / `section {name:?} exceeds the image` | -> preserved. |
| `section {name:?} is outside the file` (raw_size != available raw bytes) | -> preserved. |
| `section extent overflow` / `section {name:?} is outside the image` | -> preserved. |

Mapping behaviour: zero-filled `size_of_image` buffer, header copy, raw section
copy at RVA (raw_size == 0 sections skipped) -> preserved (test
`maps_headers_sections_and_zero_fill` ported: size 0x620000, "MZ" header,
zero-filled virtual tail, nonzero content).

### 4.2 `apply_relocations` (all preserved)

| Source item | Disposition |
|---|---|
| `delta = i64(base) - i64(image_base)`; delta == 0 -> done | -> preserved. |
| missing relocation directory with delta != 0 -> "the image relocated without a relocation directory" | -> preserved. |
| `relocation RVA overflow` / `relocation size overflow` / `relocation extent overflow` | -> preserved. |
| `relocation block overflow` (the block-size field does not fit `usize`) | -> preserved. |
| `invalid relocation directory` (end > image or size < 8) | -> preserved. |
| `invalid relocation block size` (block < 8, odd, or crossing end) | -> preserved. |
| entry kinds: 0 = skip (ABSOLUTE); 3 = HIGHLOW (i32 add of delta, `relocation target overflow` — both the page+displacement add and the target `usize` conversion, `relocated address exceeds the 32-bit image range`) | -> preserved; PE32+ adds kind 10 (DIR64) for x64 images only (I2 decision; HIGHLOW stays 32-bit-only so nothing weakens). |
| `unsupported relocation type {other}` for any other kind (e.g. 4) | -> preserved (unknown kinds still rejected; DIR64 becomes known only for 64-bit images). |
| `32-bit field overflow` / `32-bit field is outside the image` (read_u32/write_u32 bounds) | -> preserved (pure helpers, host-tested). |

Test `relocates_highlow_entries_and_rejects_unknown_types` -> ported (HIGHLOW
applied and verified, type 4 rejected, odd block size rejected, read/write at
`usize::MAX` rejected).

### 4.3 `tls()` (all preserved)

| Source item | Disposition |
|---|---|
| no TLS directory -> Ok(None) | -> preserved. |
| `truncated 32-bit TLS directory` (size < 24) | -> preserved (PE32); the PE32+ directory check uses the 40-byte form for x64 images (I2). |
| `TLS RVA overflow`; index at +8, callbacks at +12; `the TLS directory has no index slot` (index == 0) | -> preserved. |

Test `rejects_invalid_tls_and_missing_relocations` -> ported (TLS index-slot
rejection; relocation-directory rejection when the base moves without one).

### 4.4 Entry stub (`build_entry_stub`) (all preserved)

| Source item | Disposition |
|---|---|
| i686 machine-code stub, bounded `< 0x80` bytes; stdcall `ret 4` epilogue `5e 5b 5d c2 04 00` | -> preserved byte-for-byte; test `entry_stub_is_bounded_i686_machine_code` ported with the same assertions. |
| prologue argument relocation comment ("Three prologue pushes move the thread argument from entry ESP+4 to current ESP+16. Reading ESP+12 here caused the first live crash.") | -> kept as a code comment in the ported builder (behavioural contract from source comments). |
| context layout `[image_base, entry, callbacks, path, result, tls_alloc, tls_index]` at stub+0x80, path at stub+0x100 | -> preserved. |
| stage codes written to `result` field during execution (1..=4), used for `entry stage={stage}` on failure | -> preserved (same stage numbering and failure message enrichment). |
| TLS sequence: `call tls_alloc` (std) when present; result -1 -> failure; store index through the index slot; run callback list (DLL_PROCESS_ATTACH=1, reserved 0) until 0 | -> preserved byte-for-byte. |
| entry: `DllMain(base, 1, path)`; result = return value; failure path stores 0 and returns 0 | -> preserved. |
| exit code semantics: 0 -> `manual_entry_failed` ("the runtime's DLL_PROCESS_ATTACH initialization returned false") | -> preserved. |
| x64 entry stub | new (required by I4's x86_64 end-to-end manual map); same context semantics, same stage numbering; listed here because the source had no x64 path (addition, not a parity change). |

### 4.5 `remote::inject` (the remote half)

| Source item | Disposition |
|---|---|
| `manual_read` (file read error) | -> preserved. |
| `manual_image_too_large` (file > MAX_IMAGE_BYTES before parsing) | -> preserved. |
| `manual_pe` (parse/mapping errors surfaced from MappedImage) | -> preserved. |
| allocation: `VirtualAllocEx(preferred base)` then fallback `VirtualAllocEx(any)`; `manual_image_alloc` on failure | **partially dropped** (review MAJOR 2): memdiver 0.4 exposes no preferred/exact-base allocation (`Process::allocate` picks an OS-chosen base; `allocate_near` is a rel32 search; the hint allocator is private — GAPS-003). The library allocates once at an OS-chosen base via memdiver and applies relocations for that delta; the source's preferred-base attempt is intentionally dropped with this reason. Corrected observable consequence (second review): the source could not map relocation-less images either — its preserved base-0 validation pass rejects them whenever the image base is nonzero, and base-0 images fail the real-base pass. The dropped attempt only removes the delta-0 fast path: relocation entries left as loaded in the source are now applied and can fail closed with `relocated address exceeds the 32-bit image range`. Error code `manual_image_alloc` preserved. |
| `MappedImage::new(&file, 0)` first (validate before allocating), then again with the real base | -> preserved (validation pass before any target allocation). |
| `manual_import` (ImportResolver errors) | -> preserved (see 4.6). |
| `manual_tls` (tls() errors, local `LoadLibraryW` of kernel32, `TlsAlloc` resolution errors) | -> preserved (TlsAlloc resolved through the same import verification pipeline). |
| `manual_image_write` (write whole image), read-back exact verify | -> memdiver write with read-back verify (`manual_write_mismatch` equivalent). |
| `protect_image`: headers -> PAGE_READONLY (`manual_header_protect`), each nonzero section -> `section_protection` mapping (XRW/XR/X/RW/R/WC/NOACCESS from E/R/W flags) (`manual_section_protect`) | -> preserved (same mapping table, same order, same errors) over memdiver `Process::protect`. |
| `FlushInstructionCache` after protecting (`manual_cache_flush`) | -> memdiver-inject-sys FFI (memdiver has no flush; LIBRARY_GAPS.md); same error. |
| stub allocation 0x1000 RWX (`manual_stub_alloc`), stub/context/path writes (`manual_stub_write`, `manual_context_write`, `manual_path_write`), UTF-16 path with NUL | -> preserved over memdiver memory ops. |
| `entry address overflow` (base + entry_point_rva) | -> preserved. |
| `remote.call(stub, context)`; on failure: **keep** image and stub allocations, enrich message with `entry stage={stage}` (or "unreadable") | -> preserved (keep semantics and message format). |
| on success: **keep** both allocations (the image and its loader stub stay resident by design) | -> preserved. |
| result: `0x{remote_base:08x}` | -> preserved for PE32/i386 exactly (0x%08x over the u32 base). PE32+/x64 (new path, review MAJOR 1): full-width `u64` module base, reported `0x{base:016x}`; on x64 `LoadLibrary` the module base comes from a memdiver module lookup (`Process::modules()` + `same_file`), not from `GetExitCodeThread`'s DWORD-truncated HMODULE (zero DWORD + failed lookup -> `load_library_failed`). |
| `RemoteAllocation` RAII guard (drop frees unless `keep`) | -> preserved (over memdiver `Allocation`). |

### 4.6 `ImportResolver` (all preserved)

| Source item | Disposition |
|---|---|
| `the runtime has no import directory` (directory 1 missing) | -> preserved. |
| `import RVA overflow` / `import directory overflow` / `import directory is outside the image` | -> preserved. |
| `unterminated import descriptor table` (descriptor + 20 > end before the null descriptor) | -> preserved. |
| descriptor fields: OriginalFirstThunk at +0, Name at +12, FirstThunk at +16; all-zero row terminates | -> preserved. |
| per dependency: `remote_load_library` (loads the dependency in the target first) with `load dependency {dll}: ...` wrapping | -> preserved (same order: load in target, then resolve). |
| local `load_local` (`LoadLibraryW` in the injector; `local LoadLibraryW failed for {name:?}`) | -> memdiver-inject-sys local-loader helper (same error). |
| `refresh modules: ...` (module snapshot refresh per dependency) | -> preserved (via memdiver `Process::modules()`). |
| thunk source: OriginalFirstThunk if present else FirstThunk; IAT written at FirstThunk + index*4; `IAT offset overflow` / `import thunk overflow` | -> preserved. |
| `MAX_IMPORTS_PER_DLL = 65_536`; `unterminated import thunk for {dll}` | -> preserved. |
| ordinal imports (value & 0x8000_0000): `GetProcAddress(module, ordinal)`, `ordinal {n} was not found` | -> preserved. |
| named imports: name at value+2 (`import name overflow`), `import name contains NUL`, `import {name:?} was not found` | -> preserved. |
| `verify_procedure`: `GetModuleHandleExW(FROM_ADDRESS)` on the resolved local address (`could not identify an import's actual module`), local module path (`could not read an import module path` from `GetModuleFileNameW`), per-path base cache (`an import module changed base during resolution`), remote module lookup by `same_file` (`remote import module {path:?} was not found`), local/remote base equality (`local/remote base mismatch for {path:?}: ...`) — the "modules must be loaded at the same base locally and remotely" rule — then the address must fall inside the remote module (`resolved import precedes its module` / `resolved import is outside the remote module`) | -> preserved exactly for PE32/i386 (same checks, same order, same errors, same u32 arithmetic). On PE32+/x64 (review MAJOR 1) all bases, addresses and comparisons are full-width (`Address`/`u64`); the base-equality check is never truncated (truncation could falsely equate different x64 bases). This is the core import-safety invariant; no relaxation. `remote import base disappeared` (the second remote-module lookup failing) is preserved with its message. |
| `string_at` (`string RVA overflow`, `string is outside the image`, `unterminated image string`, `image string is not UTF-8`) | -> preserved. |
| `manual_write_mismatch` read-back verify on every remote write | -> preserved. |

### 4.7 `manual_map::mapping_exists`

| Source item | Disposition |
|---|---|
| parse expected image (`manual_pe`), header length capped at file length | -> preserved. |
| scan 0x10000..0x8000_0000 via `VirtualQueryEx`; unqueryable -> advance 0x10000 | -> memdiver `Process::region_map()`/regions (memdiver owns `VirtualQueryEx`); same candidate filter: `MEM_COMMIT` + `MEM_PRIVATE` + `AllocationBase == BaseAddress`. |
| `manual_scan` ("virtual address overflow", "virtual query did not advance") | -> preserved (guards kept as loop invariants). |
| candidate header must parse as PE with equal `timestamp`, `size_of_image`, `entry_point_rva`, `image_base`, `machine` | -> preserved (field-by-field equality identical). |
| first section: `raw_size >= 16` and its first 16 raw bytes equal the live bytes at base+VA | -> preserved. |
| return true/false | -> preserved. |

## 5. Error/code surface (stable strings)

All `Report::error(code, ...)` codes survive as `InjectError::code()`:
`manual_read`, `manual_image_too_large`, `manual_pe`, `manual_image_alloc`,
`manual_import`, `manual_tls`, `manual_entry`, `manual_image_write`,
`manual_stub_alloc`, `manual_stub_write`, `manual_context_write`,
`manual_path_write`, `manual_cache_flush`, `manual_header_protect`,
`manual_section_protect`, `manual_write_mismatch`, `manual_entry_failed`,
`manual_scan`, `remote_alloc`, `remote_write`, `remote_write_mismatch`,
`remote_thread`, `remote_wait`, `remote_thread_timeout`, `remote_exit_code`,
`load_library_failed`, `kernel32_module`, `load_library_address`,
`path_too_long`, `thread_snapshot`, `hijack_no_thread`, `hijack_open_thread`,
`hijack_suspend`, `hijack_already_suspended`, `hijack_get_context`,
`hijack_alloc`, `hijack_write`, `hijack_write_mismatch`, `hijack_cache_flush`,
`hijack_set_context`, `hijack_resume`, `hijack_result`, `hijack_thread_exited`,
`hijack_timeout`, `hijack_wait`, `hijack_confirm_suspend`,
`hijack_confirm_context`, `hijack_confirm`, `hijack_confirm_timeout`,
`file_identity_open`, `file_identity`, `module_snapshot`,
`module_snapshot_first`, `process_snapshot`, `process_snapshot_first`.

Translation rule for memdiver-originating failures (review MAJOR 3): where
the source called its own helper and raised one of these codes, the library
wraps the memdiver error and keeps the source's code on `InjectError::code()`.
Concretely: memdiver `Process::modules()`/`module_map()` failures become code
`module_snapshot` (`module_snapshot_first` is memdiver's implementation detail
and is not separately observable — it is listed for continuity only); memdiver
process-enumeration failures (only reachable through Grimoire's target
discovery, which stays there) keep codes `process_snapshot`/
`process_snapshot_first` in Grimoire's shim; memdiver memory errors keep
their stage codes from the rows above (`manual_image_alloc`, `remote_write`,
`manual_image_write`, `manual_header_protect`, `manual_section_protect`, ...)
with the memdiver error as the source chain. Consumers therefore see the same
stable codes as with the helper.

Codes that belong to Grimoire's CLI/discovery (`invalid_arguments`,
`target_not_found`, `target_ambiguous`, `proxy_already_loaded`, `target_path`,
`open_process`) stay in Grimoire and are listed in sections 1-2 for
continuity only — except `open_process`, which the library also uses for
`Injector::open`/`new` failures (section 1; the source's `OwnedHandle::new`
raised it inside `find_target`, where it was swallowed by the candidate loop).
Status strings `injected` / `already_loaded` / `error` survive as `InjectStatus`/
error presence. `Report::already_loaded()`'s wire rendering (message "the
selected runtime DLL is already loaded", module JSON `null`) is produced by
the shim from `InjectStatus::AlreadyLoaded` + `InjectReport::module == None`;
error reports' module `null` maps to the error variants (which carry no
module).

## 6. grimoire-loader/src/inject.rs (the launcher)

| Source item | Disposition |
|---|---|
| `InjectionMethod` / `ExecutionMethod` enums + `parse`/`name` (duplicate of the helper's; the loader's `parse` returns `Result<_, LoaderError>` rather than the helper's `Result<_, String>`) | -> single library copy (`Method`/`Execution`); Grimoire parses config strings through `from_name` after migration. |
| `InjectionRequest`/`InjectionOutcome`/`CommandSpec`/`CommandOutput`/`CommandRunner`/`SystemRunner` (umu-run/Proton launching, streaming capture, 1 MiB output cap, report-as-completion-boundary kill, 100 ms drain, `the Windows helper exceeded its {} second timeout`, `could not start ...`, `could not capture helper stdout`, `wait for Windows helper`) | stays: launching a helper exe inside a Wine prefix is Grimoire's deployment mechanism (loader/config layer). After the migration the helper becomes a thin shim over memdiver-inject, and (I5, if go) the loader can call the library natively; until then this machinery remains in Grimoire unchanged. |
| `inject`/`inject_with` orchestration (refresh the client with `crate::find`, `validate_request`, run the helper, dispatch on the report status): `the helper reported injection but exited unsuccessfully`, `the Windows helper returned no report`, `helper target_pid exceeds u32`, `the injected runtime rejected the client: {line}` / runtime-init wait, `already_loaded` outcome, `error` formatted `{code}: {message}`, `unknown helper status {other:?}` | stays: the helper-process workflow and the runtime log protocol are Grimoire's launcher layer (the report protocol rows above). Nothing in this dispatch moves; every named rejection remains tested in Grimoire's tree. |
| `command_spec` construction: `umu-run` with helper args, or an absolute Proton install's `proton runinprefix`; environment `WINEPREFIX`, `PROTONPATH` (default `GE-Proton`), `GAMEID` (default `umu-default`), `STEAM_COMPAT_DATA_PATH`; working directory = client root; Windows-side paths via `wine_path` | stays: launcher/config policy (which runner, which prefix, which Proton). The `--method`/`--execution` forwarding it performs is covered by the `Method`/`Execution` name row above. |
| `parse_report` (`GRIMOIRE_INJECTOR ` marker, last matching line, JSON) + `report_string` (`the Windows helper report has no string {key:?}`) | stays: the helper report protocol is Grimoire's (named in the skill as staying). |
| `wait_for_runtime` (`the injected runtime rejected the client: {line}`, `the DLL loaded but no fresh supported event=init line appeared in ...`), `has_field` | stays: the runtime's log protocol and guard verdicts are Grimoire runtime policy. |
| `default_dll`/`default_helper`/`manifest_artifacts`/`read_manifest`/`workspace_artifact` (GRIMOIRE_RUNTIME_DLL/GRIMOIRE_INJECTOR env, `grimoire.loader.artifacts.v1`) | stays: config/artifact layout. |
| `validate_request`: zero timeout (`the helper timeout must be nonzero`), non-absolute `runtime_home`, client fingerprint `evaluate` (`refusing unsupported client ...`) | stays: config + client fingerprint guard (named in the skill as staying). |
| `validate_i386` (`{role} {} is not PE32`, `{role} {} is {}, not i386`) on the runtime DLL and the helper before running | stays in Grimoire's loader (deployment policy for its own artifacts); the library enforces machine checks where they belong: ManualMap rejects non-PE32/PE32+ (and the I2 decision extends the accepted set), LoadLibrary leaves validation to the target loader (source parity: the helper never validated for LoadLibrary). |
| artifact-must-be-outside-client-tree checks (`the {role} must be outside the client installation {}`), including the in-tree-symlink variant (canonicalize + absolute-prefix checks) | stays: Grimoire deployment policy (anti-overwrite rules for the client installation). |
| Z: drive checks (`the target prefix has no usable Z: drive ...`, `the target prefix's Z: drive does not map to /`) | stays: launcher policy for the umu-run hand-off. |
| `wine_path` (`Wine path conversion needs an absolute path`, `path is not valid UTF-8 and cannot be passed to Wine`, `Z:` + backslash conversion) | stays with the launcher (it exists to pass paths to the helper exe); the library takes host-side paths and does its own UTF-16 conversion internally. |
| `output_diagnostics` (last 2000 chars of helper stderr) | stays: helper diagnostics plumbing. |
| Tests: `converts_host_paths_to_z_drive_paths`, `joins_the_targets_prefix_and_checks_the_proxy_module`, `a_remote_load_is_not_success_until_the_runtime_reports_init`, `rejects_a_non_i386_runtime_before_running_the_helper`, `rejects_artifacts_inside_the_client_tree`, `rejects_an_in_tree_symlink_to_an_external_artifact`, `a_helper_error_includes_its_stable_code`, `missing_reports_never_count_as_success`, `system_runner_*` (3), `an_absolute_proton_install_uses_runinprefix`, `helper_paths_are_absolute_before_conversion`, `reads_the_neutral_artifact_manifest`, `manual_map_is_forwarded_to_the_helper` | dropped from the library test set with the launcher code they protect (all of it stays in Grimoire per the rows above; the enum forwarding test is superseded by the ported `Method`/`Execution` name tests). No behaviour they cover disappears: each remains tested in Grimoire's tree. |

## 7. Cleanup discipline (cross-cutting)

Source rule: every remote allocation is freed on every failure path unless the
remote thread may still be executing (then it is deliberately kept, the keep is
reported, and `argument_in_use` says the caller must not free it either).
-> preserved as stated in 2/3/4.5; the safe crate never leaks an allocation on
a path where the source freed one, and never frees one where the source kept
one.

## 8. Tests ported (summary)

| Source test | Destination |
|---|---|
| `execution::tests::parses_execution_names_and_rejects_unknown_values` | memdiver-inject `Execution` tests |
| `execution::tests::trampoline_restores_through_original_eip_and_uses_stdcall` | memdiver-inject-sys trampoline builder tests (byte-exact) |
| `manual_map::tests::maps_headers_sections_and_zero_fill` | memdiver-inject mapping-core tests |
| `manual_map::tests::relocates_highlow_entries_and_rejects_unknown_types` | memdiver-inject mapping-core tests |
| `manual_map::tests::rejects_unsupported_pe_features_before_mapping` | memdiver-inject mapping-core tests |
| `manual_map::tests::rejects_invalid_tls_and_missing_relocations` | memdiver-inject mapping-core tests |
| `manual_map::tests::entry_stub_is_bounded_i686_machine_code` | memdiver-inject entry-stub tests (byte-exact assertions kept) |
| `main.rs` CLI tests (4) | dropped with the CLI (stays in Grimoire; see section 1) |
| `inject.rs` launcher tests (15) | dropped with the launcher (stays in Grimoire; see section 6) |

New tests for the generalisation (not from the source): PE32+ mapping and
DIR64 relocations, x64 entry stub, error-code stability, `same_file`/
normalisation, protection mapping table, and the end-to-end fixture suites of
I4.
## 9. Mechanism coverage and intentional deviations (`inj-i3-windows-mechanism`)

Every source stage code survives as a stable `InjectError::code` /
`ExecutionError::code` / `SysError` code with its message preserved:

| Source area | Codes (verbatim) | Ported to |
| --- | --- | --- |
| `execution.rs` remote thread | `remote_thread`, `remote_wait`, `remote_thread_timeout`, `remote_exit_code` | `memdiver-inject-sys::windows::InjectorHandle::remote_thread` |
| `execution.rs` hijack | `thread_snapshot`, `hijack_no_thread`, `hijack_open_thread`, `hijack_suspend`, `hijack_already_suspended`, `hijack_get_context`, `hijack_alloc`, `hijack_write`, `hijack_write_mismatch`, `hijack_cache_flush`, `hijack_set_context`, `hijack_resume`, `hijack_result`, `hijack_thread_exited`, `hijack_timeout`, `hijack_wait`, `hijack_confirm_suspend`, `hijack_confirm_context`, `hijack_confirm`, `hijack_confirm_timeout` | `InjectorHandle::hijack_thread` + `confirm_trampoline_returned` (i686) |
| `manual_map.rs` remote load | `path_too_long`, `remote_alloc`, `remote_write`, `remote_write_mismatch`, `load_library_failed` | `memdiver_inject::inject::remote_load_library` |
| `manual_map.rs` remote map | `manual_image_too_large`, `manual_pe`, `manual_image_alloc`, `manual_import`, `manual_tls`, `manual_image_write`, `manual_write_mismatch`, `manual_header_protect`, `manual_section_protect`, `manual_cache_flush`, `manual_stub_alloc`, `manual_stub_write`, `manual_context_write`, `manual_path_write`, `manual_entry`, `manual_entry_failed` | `memdiver_inject::flow::manual_map` + `write_verified` |
| `win.rs` pre-checks | `open_process`, `module_snapshot`, `already_loaded` report | `Injector::open` / `is_loaded` / `mapping_exists` |

Cleanup discipline (`keep` on ambiguous outcomes — deliberately leaked
remote allocations), the failure message texts
(`"...argument memory was left allocated"`, `"...allocations were left in
place"`, `"; entry stage=N"` enrichment, `"{code}: remote bytes did not read
back exactly"`), the SuspendedThread resume guard, the trampoline
confirmation loop and the report shape (`module: Option<u64>`) are preserved.

Message accuracy (scope of "preserved"): every source stage code is verbatim
and every stable source message is verbatim. The combined `Display` of the
error type renders `{code}: {message}` for platform and memdiver-sourced
failures (the source printed code and message as separate report fields);
I/O failures render `read DLL: {io error}` exactly as the source's
`manual_read` message, with the path kept programmatically. Raw OS codes are
kept either in the message (`Win32 error N (0xN)`, sys-owned failures) or in
the source chain (memdiver-owned failures).

Intentional deviations (each reasoned; none weakens a source rejection):

1. **OS-code message shape.** Failures owned by the sys FFI keep the source's
   `Win32 error N (0xN)` rendering (`SysError`); failures surfacing through
   `memdiver` render `{code}: {memdiver error}` with the raw OS code in the
   source chain instead of in the message. Sanctioned by design section 5.
   Read-back failures across the map keep the source's mismatch message and
   attach the I/O cause in the source chain (composite failures keep both
   causes, per the workspace error policy).
2. **`PAGE_WRITECOPY` unrepresentable** (GAPS-005): `WriteCopy` sections pass
   `Protection::WRITE` alone; memdiver rejects the protection change and the
   map fails closed with `manual_section_protect`.
3. **`AllocationBase` scan filter** (GAPS-006): restored exactly via a narrow
   `VirtualQueryEx` primitive in `memdiver-inject-sys`; the only remaining
   change is the scan ceiling — the source scanned `0x10000..0x8000_0000`
   (its PE32 world), while x64 targets scan to the Windows x64 user-mode
   limit `0x0000_8000_0000_0000`, where the last real region ends the loop
   (additive widening).
4. **x64 verified lookup** (DL-007): on x64 the `LoadLibraryW` module base is
   derived from the verified module lookup (the DWORD exit code is
   truncated); the source's zero-DWORD failure semantics remain the fallback
   and a failed lookup keeps its cause under the specified message. On PE32
   the source semantics stand unchanged (no lookup runs).
5. **Additive bitness rejection** (DL-007): manual map rejects
   image/target-bitness mismatch as `Unsupported` before touching the target,
   and HijackThread rejects a 64-bit *target* (an i686 build must not hijack
   an x64 process) as well as a non-i686 *build*.
6. **Dependency loads** keep the source's exit-code semantics on every
   bitness (a nonzero exit code succeeds); the x64 verified lookup only
   rescues a truncated zero exit code, and bare dependency names match by
   file name (the top-level DLL never falls back to name matching) — see the
   DL-007 clarification, including its residual 4 GiB-boundary corner.
   The top-level x64 report matrix (item 4) is unchanged. Failure
   precedence matches
   the source exactly up to entry resolution: descriptor read, dependency
   load, local load, module refresh, then the thunk walk. Within one
   dependency the thunk table is fully walked before its entries resolve,
   so the *order* of two independent failures inside one dependency (a
   malformed later thunk vs. an earlier unresolvable import) can differ from
   the source while the same failures are produced with the same messages.
7. **Hijack resume-failure strengthening.** The source restores the original
   `EIP` after a failed `ResumeThread` without checking the restore and
   reports `argument_in_use = false`; the port checks the restore and, when
   it fails, keeps the trampoline allocation and reports
   `argument_in_use = true` (the thread may resume into the trampoline at any
   time). Same code (`hijack_resume`); when the restore also fails, the
   message names both OS codes (composite failure) and the resume code leads.
8. **Trampoline confirmation strengthening.** The source ignores
   `ResumeThread` failures inside `confirm_trampoline_returned` and can
   report success with the thread left suspended; the port reports
   `hijack_confirm_resume` with the OS code instead; when the
   context read also failed, both OS codes appear in the message and the
   context error is captured before the resume can overwrite it.
9. **Trust boundary and target-match enforcement** (DL-008). The source is
   a CLI that assumes a trusted DLL and a same-architecture helper. The
   library API states the trust boundary: manual-map resolution loads every
   dependency into the injector process (running their `DllMain` in the
   caller's address space), so `Injector::inject` takes a `TrustedDll`
   declaration (`unsafe fn` is impossible under `forbid(unsafe_code)`). The
   declaration is not validation: dependency names come from the input PE
   and resolve through the standard loader search order, and the API
   documents that the caller must control that resolution context.
   Additive rejections: the injector build's machine architecture must
   match the target's (the main executable is positively identified by its
   file name against the process name — the module table is sorted by load
   address — and its PE header must fit inside the module; only explicit
   I386/I386 and AMD64/AMD64 pairings are accepted, anything unestablished
   fails closed as `Unsupported`), and every remote-thread start address is
   established as valid in the target before use: the injector's
   `LoadLibraryW` address must lie inside the same module file, at the same
   base, in the target (both the LoadLibrary method and the manual-map
   dependency loads run that address; the generated stub is established by
   construction; `Unsupported`). The sys hijack entry verifies that its
   process handle, memory handle and thread pid name the same target
   (`hijack_target_mismatch`) and that the opened thread still belongs to
   the target after `OpenThread` (thread-id recycling; the handle carries
   the query right `GetProcessIdOfThread` needs, and a failed query keeps
   its own Win32 code as `hijack_thread_owner` instead of masquerading as a
   mismatch). The DLL path is validated and passed to the loader and the
   entry stub as the lossless native wide form with embedded NULs rejected
   (`path_invalid`, before any precheck runs) and the stub path write is
   bounded against the stub allocation before it is issued
   (`path_too_long`). Path-identity decisions compare normalised native wide
   forms and handle identity (the handle fallback terminates wide units at
   its FFI boundary) — lossy display strings are never evidence of identity
   — and the execution boundaries (entry establishment, the refreshed
   import cache) require handle identity outright: normalised equality is
   not proof of identity in a case-sensitive directory. The import cache
   rechecks the refreshed snapshot so a reused base cannot impersonate a
   cached module. The x64 mapping scan keeps the source's skip-64-KiB rule
   for ordinary gaps but treats other query failures as terminal
   (`manual_scan` with the OS code) instead of scanning an unbounded
   address space, and a failed stage read after an entry failure is kept as
   the second cause (`BothCauses`) beside the source's message. None of
   these weaken a source rejection.

Stayed in Grimoire (parity section 5, unchanged): the CLI contract and its
tests (`main.rs`), the loader policy and runner tests
(`grimoire-loader/src/inject.rs`), `Report` JSON shaping, `PeImage` error
messages behind `manual_pe`, and Wine launcher/runner behaviour.
