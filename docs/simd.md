# SIMD candidates after the memdiver 0.6.1 upgrade

Start with the byte search in [`string_at`](../memdiver-inject/src/mapping.rs).
Measure the whole parser before adding a direct dependency. The other loops
tested below have simpler alternatives or inconsistent gains.

`memdiver-core` 0.6.1 already uses `wide` 1.8 for masked pattern matching
(`u8x64`) and UTF-16 terminator searches (`u16x16`). `memdiver-image` uses
`memchr` for byte terminators. Cargo resolves one copy of `wide` 1.8.0.
Using it directly would require declaring it in the consuming crate.

## What to benchmark next

1. **First NUL in a byte slice.** `string_at` searches the remaining bytes
   for each DLL or symbol name. Compare 16 bytes at a time with zero using
   `wide::u8x16`. The first set bit of a nonzero equality mask gives the
   earliest match. Search the final partial chunk scalarly. Compare against
   `memchr` on both short names and long unterminated inputs. Keep the
   existing bounds, missing-terminator and UTF-8 errors. Test offsets around
   15/16 and 31/32, multiple NULs and invalid UTF-8 before and after the NUL.
2. **Native path normalization.** [`normalize_wide`](../memdiver-inject-sys/src/trampoline.rs)
   replaces slashes, strips a prefix and lowercases ASCII. A single pass
   after recognizing the prefix beat explicit `u16x16` masks. Check mixed
   slash forms of the prefix and preserve non-ASCII units and lone surrogates.
3. **UTF-16 NUL validation.** [Path validation](../memdiver-inject/src/flow.rs)
   uses `contains(&0)`. A `u16x16` zero comparison helped at some lengths
   but lost at others. Keep the standard library version unless a profile
   shows a material cost on real paths.

The call crates have little contiguous work per call. They accept at most
six arguments, and [struct packing](../memdiver-call-sys/src/structs.rs)
handles four or eight bytes per word. Leave these loops alone.

## Local measurements

These are synthetic microbenchmarks on an i7-13700K, Linux x86-64,
`rustc 1.100.1 -O` with default CPU features. Times are median nanoseconds
per operation across seven runs on warm data. They exclude process I/O
and do not predict end-to-end speedups.

| Operation | Current | `wide` | Other baseline |
| --- | ---: | ---: | ---: |
| First NUL, mixed 5–36 byte names | 10.55 | 1.15 | 2.10 (`memchr`) |
| First NUL at byte 512 | 107.4 | 9.6 | 4.5 (`memchr`) |
| Normalize 64 UTF-16 units | 34.5 | 10.9 | 8.9 (single scalar pass) |
| Check 24 units for NUL, absent | 5.5 | 2.9 | |
| Check 128 units for NUL, absent | 2.6 | 3.0 | |

The mixed search used 1,024 varying offsets in a 64 KiB buffer repeated
1,000 times per run. Each search received the slice from its offset to the
end of the buffer, so bytes after the terminator were available. The fixed
cases used 100,000 repetitions per run. Normalization included allocating
the result. The byte search excluded UTF-8 validation and string allocation.
