# SIMD candidates after the memdiver 0.6.1 upgrade

[`string_at`](../memdiver-inject/src/mapping.rs) now uses `wide::u8x16`
to find the first NUL in a DLL or symbol name. The lowest set bit in the
first matching block identifies the terminator. A scalar search handles
the last 0–15 bytes. UTF-8 validation still covers only the bytes before
the terminator.

`memdiver-core` 0.6.1 already uses `wide` 1.8 for masked pattern matching
(`u8x64`) and UTF-16 terminator searches (`u16x16`). `memdiver-image` uses
`memchr` for byte terminators. Cargo resolves one copy of `wide` 1.8.0
for both `memdiver-core` and `memdiver-inject`.

## Import parser measurements

The full `import_plan` call took about 9–11% less time with `wide` on two
valid synthetic inputs. `memchr` was fastest on a long unterminated string.
Times below are nanoseconds per call, including UTF-8 validation, allocation
and dropping the result. The image was built once before timing.

| Synthetic PE32 input | Scalar | `wide` | `memchr` |
| --- | ---: | ---: | ---: |
| `test_image::with_imports()` | 91.3 | 81.3 | 87.3 |
| 16 named entries, 8–33 bytes each | 736.8 | 674.0 | 730.3 |
| No NUL in the final 253,614 bytes | 48,195 | 4,643 | 1,826 |

Each figure is the median of three runs of nine batches, taking the median
within each run. Batch sizes were 200,000, 25,000 and 250 calls respectively.
The host and compiler were the same as for the isolated searches below.

## Other candidates

1. **Native path normalization.** [`normalize_wide`](../memdiver-inject-sys/src/trampoline.rs)
   replaces slashes, strips a prefix and lowercases ASCII. A single pass
   after recognizing the prefix beat explicit `u16x16` masks. Check mixed
   slash forms of the prefix and preserve non-ASCII units and lone surrogates.
2. **UTF-16 NUL validation.** [Path validation](../memdiver-inject/src/flow.rs)
   uses `contains(&0)`. A `u16x16` zero comparison helped at some lengths
   but lost at others. Keep the standard library version unless a profile
   shows a material cost on real paths.

The call crates have little contiguous work per call. They accept at most
six arguments, and [struct packing](../memdiver-call-sys/src/structs.rs)
handles four or eight bytes per word. Leave these loops alone.

## Isolated search and normalization measurements

These are synthetic microbenchmarks on an i7-13700K, Linux x86-64,
`rustc 1.100.1 -O` with default CPU features. Times are median nanoseconds
per operation across seven runs on warm data. They exclude process I/O
and do not predict end-to-end speedups.

| Operation | Original | `wide` | Other baseline |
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
