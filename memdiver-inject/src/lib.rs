//! PE manual mapping and DLL injection into another local process on Windows.
//!
//! This crate is the safe API half of the injection layer of the
//! `memdiver-call` workspace: it orchestrates `LoadLibrary` and explicit
//! manual-map injection on top of the published `memdiver` facade for all
//! memory, process and module work, `memdiver-image` for PE parsing, and
//! `memdiver-call` where a plain remote call is enough. All FFI and thread
//! control lives in `memdiver-inject-sys`; this crate is
//! `#![forbid(unsafe_code)]`.
//!
//! Injection is invasive: it executes code inside the target and can corrupt
//! it. The crate never validates a DLL's behaviour, only its structure. Tests
//! run exclusively against fixture processes started by the tests.
//!
//! # Status
//!
//! Under construction (extraction work package 3, tasks `inj-i2-mapping-core`
//! and later). The public API is not stable yet.

#![forbid(unsafe_code)]
