# memdiver-inject-sys

Unsafe platform mechanism for [`memdiver-inject`](https://docs.rs/memdiver-inject):
remote-thread execution, the i686 thread-hijack trampoline, the local-loader
import helpers, file identity checks and the explicit instruction-cache flush
(GAPS-001). Part of the
[`memdiver-call`](https://github.com/mztikk/memdiver-call) workspace.

This crate is the only place the injection workspace carries `unsafe`: every
block has a `// SAFETY:` comment naming the invariant that makes it sound,
and all remote memory goes through `memdiver` (no private
`VirtualAllocEx`/`WriteProcessMemory` wrappers). The API is not stable yet.
