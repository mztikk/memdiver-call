# Library gaps

Things the extraction libraries (memdiver, memdiver-call) do not provide that
the ported code needs. Recorded per STANDARD_RULES; the owner decides whether
the libraries grow these. The library repos are never edited by this work
package.

## GAPS-001 — memdiver: no instruction-cache flush primitive (task `inj-i1-design`)

Source behaviour (Grimoire `manual_map.rs`, `execution.rs`): after writing
generated code into the target (entry stub, hijack trampoline) and after
setting final section protections, the injector calls
`FlushInstructionCache(process, base, len)` and treats failure as an error
(`manual_cache_flush`, `hijack_cache_flush`). `memdiver-sys` documents the
deliberate absence ("The write does not call `FlushInstructionCache`...
a cache-flush operation is not provided yet"; `Process::write_code` relies on
x86/x86_64 cache coherence instead).

Impact on memdiver-inject: `memdiver-inject-sys` calls `FlushInstructionCache`
directly (one FFI call, `// SAFETY:` documented) to keep the source's error
semantics. This is not a `VirtualAllocEx`/`WriteProcessMemory` re-implementation,
so the "no private wrappers where memdiver has them" rule is not violated.

Proposal for the owner: add `Process::flush_instruction_cache(address, len)`
to memdiver (no-op with `Ok` on Linux/x86, real call on Windows). Until then
memdiver-inject-sys keeps its own call.

## GAPS-003 — memdiver: no preferred/exact-base remote allocation (task `inj-i1-design`, review MAJOR 2)

Source behaviour (Grimoire `manual_map.rs`): the image allocation is attempted
first at the PE preferred base (`VirtualAllocEx(process, preferred, ...)`) and
only then anywhere (`VirtualAllocEx(process, null, ...)`). A DLL whose
preferred base is free therefore loads with relocation delta 0 and needs no
relocation directory. `memdiver` 0.4's public `Process::allocate(size,
protection)` allocates at an OS-chosen base; `allocate_near` searches within
rel32 distance of a target address (a different purpose); the hint-taking
allocator is private (`allocate_with_hint`).

Impact on memdiver-inject: the two-attempt behaviour cannot be expressed with
memdiver's public API. Decision (recorded in parity.md 4.5): `allocate` at any
base and apply relocations for that delta; the preferred-base attempt is
dropped. Corrected observable consequence (second review): the source never
successfully mapped a relocation-less image — its preserved base-0 validation
pass (`MappedImage::new(&file, 0)`) requires a relocation directory whenever
the image base is nonzero, and base-0 images fail the real-base pass. The
dropped attempt only removes the delta-0 fast path: relocation entries that
would have been left as loaded (valid at the preferred base) are now applied
at the OS-chosen delta and can fail closed with
`relocated address exceeds the 32-bit image range`. No rejection is gained or
lost.

Proposal for the owner: expose a preferred/hint allocation on `Process`
(`allocate_at(address, size, protection)` falling back internally or failing).
With it, the source's exact two-attempt behaviour can be restored.

## GAPS-004 — memdiver: no file-identity primitive (task `inj-i1-design`)

Source behaviour (Grimoire `win.rs`): `same_file` compares two paths by
opening each with `CreateFileW` and comparing
`GetFileInformationByHandle` identity (volume serial, file index, size, last
write), falling back to false when either cannot be read. `memdiver` 0.4 has
no file-identity API (`Module::path` is a string only).

Impact on memdiver-inject: `same_file` and its FFI live in
`memdiver-inject-sys` (local Win32 calls, not remote memory work). Proposal
for the owner: a `memdiver` file-identity helper would let consumers share it.

## GAPS-002 — memdiver-call: no automatic safe-point selection for Wine x86 targets (task `inj-i1-design`)

`memdiver-call`'s wine32 mechanism takes a caller-supplied safe point
(`CallOptions::with_safe_point`); without one, a call only proceeds when the
thread is already stopped in 32-bit mode. There is no library primitive that
selects a safe point automatically ("thread-safe safe-point selection" in the
I5 description). Impact: the I5 stretch path requires the caller (or a test
fixture) to name an instruction address the target's main thread reaches
regularly. Recorded now so the owner sees it before I5; no memdiver-call change
is requested without the owner's decision.
## GAPS-005 — memdiver: `Protection` cannot express `PAGE_WRITECOPY` (task `inj-i3-windows-mechanism`)

Source behaviour (Grimoire `manual_map.rs` `section_protection`): the
write-copy case maps to `PAGE_WRITECOPY` (write access to a copy-on-write
page). `memdiver` 0.4's `Protection` is read/write/execute flags and its
`protection_to_page` deliberately returns `None` for write-without-read, so
`PAGE_WRITECOPY` is unrepresentable.

Impact on memdiver-inject: `SectionProtection::WriteCopy` is preserved in the
enum and the seven-case table is unchanged, but the writer passes
`Protection::WRITE` alone; memdiver rejects the protection change and the
manual map fails closed with the preserved `manual_section_protect` code.
Sections with `IMAGE_SCN_MEM_WRITE` without `IMAGE_SCN_MEM_READ` are rare in
practice. Proposal for the owner: a `Protection` flag for write-copy pages
would restore exact parity.

## GAPS-006 — memdiver: `Region` has no allocation base (task `inj-i3-windows-mechanism`)

Source behaviour (Grimoire `manual_map.rs` `mapping_exists`): candidate
regions require `State == MEM_COMMIT && Type == MEM_PRIVATE &&
AllocationBase == BaseAddress` — the last clause restricts candidates to the
first region of each allocation. `memdiver` 0.4's `Region` exposes base,
size, protection, kind and path, but no allocation base.

Impact on memdiver-inject: worked around with a narrow `VirtualQueryEx`
primitive in `memdiver-inject-sys` (`virtual_query` exposes `AllocationBase`
alongside base/size/state/type), so `mapping_exists` reproduces the source's
exact candidate filter and scan behaviour. The workaround is confined to the
FFI layer and used only where memdiver has no equivalent. Proposal for the
owner: `Region::allocation_base` would let the workaround go away.
## GAPS-007 — memdiver: Linux module enumeration misses Wine 32-bit PE modules (task `inj-i5-linux-native-wine`)

`Process::modules()` on Linux groups `/proc/<pid>/maps` entries by file
identity and lists only files with an executable file-backed mapping. Wine
(wow64, 32-bit PE under wine64) maps the sections of runtime-loaded 32-bit
PE modules anonymously — only header and data pages stay file-backed
(`r--`/`rw-`) — so a DLL loaded with `LoadLibraryW` does not appear in the
module list and `Process::module_at` cannot see it. The observed extent on
the tested Wine build: the main executable and runtime-loaded DLLs are
invisible, while system modules (`kernel32.dll`, `ntdll.dll`,
`kernelbase.dll`, ...) and Unix libraries are listed. The I5 path depends
on that listing for `kernel32` (its resolver short-circuits through it);
whether the main executable and builtins appear is Wine-build-specific, so
the safe assumption is only that runtime-loaded 32-bit PE modules are
missing.

Impact on memdiver-inject's I5 path: module lookup by name and
address-containment checks through `Module` are unavailable for 32-bit PE
modules. The path derives the module span from the PE headers at the
`LoadLibraryW` result base (`SizeOfImage`) instead, which also resolves
api-set aliases authoritatively (see DL-010). A `memdiver` fix would make
module-at-address and mapping scans work for Wine PE targets generally.
