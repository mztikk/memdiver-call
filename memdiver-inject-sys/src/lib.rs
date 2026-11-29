//! Unsafe platform mechanism for [`memdiver-inject`](https://docs.rs/memdiver-inject).
//!
//! This crate owns the thread-control mechanics injection needs beyond a plain
//! remote call: remote-thread execution (`CreateRemoteThread`) and i686 thread
//! hijacking with a generated trampoline. It deliberately contains no
//! injection policy; `memdiver-inject` validates and orchestrates, this crate
//! performs the platform calls.
//!
//! Every `unsafe` block carries a `// SAFETY:` comment naming the invariant it
//! relies on. Errors keep the raw OS error code and operation context.
//!
//! # Status
//!
//! Under construction (extraction work package 3, task `inj-i3-windows-mechanism`
//! and later). The public API is not stable yet.
