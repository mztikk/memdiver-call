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
//! Manual-map import resolution additionally loads every dependency into the
//! **injector's own process** with `LoadLibraryW` (the Grimoire strategy),
//! executing each dependency's `DllMain` in the caller's address space. For
//! that reason [`Injector::inject`] requires a [`TrustedDll`] declaration:
//! the DLL and its dependencies must be trusted code in both processes, and
//! the declaration is not validation — dependency names come from the input
//! PE and resolve through the standard loader search order, so the caller
//! must control that resolution context (see [`TrustedDll`]).
//!
//! The stable error codes ([`InjectError::code`]) match the report codes of
//! the Grimoire injector this crate replaces; `reports/inj-i1-design/parity.md`
//! is the behavioural contract.
//!
//! # Status
//!
//! Under construction (extraction work package 3). The pure mapping core, the
//! error surface, the injection orchestration, both execution methods, the
//! end-to-end test suites and the native Linux -> Wine path (`wine`) are in
//! place; release preparation arrives in the remaining phase. The public API
//! is not stable yet.
//!
//! # Platform
//!
//! Compiles on every host. The Windows injection flows run only when
//! compiled for Windows and fail closed as [`InjectError::Unsupported`]
//! elsewhere; [`wine`] is the native Linux -> 32-bit Windows PE under Wine
//! path (the I5 stretch).

#![forbid(unsafe_code)]

mod entry;
mod error;
#[cfg(windows)]
mod flow;
#[cfg(windows)]
mod imports;
mod inject;
mod mapping;
mod options;
#[cfg(test)]
mod test_image;
pub mod wine;

pub use entry::{build_entry_stub, build_entry_stub_x64};
pub use error::{BothCauses, ExecutionError, InjectError};
pub use inject::{InjectReport, InjectStatus, Injector, TrustedDll, format_module_base, same_path};
pub use mapping::{
    ImageInfo, ImportEntry, ImportKind, ImportPlan, MappedImage, MappingError, SectionProtection,
    TlsInfo, import_plan, section_protection,
};
pub use options::{Execution, InjectOptions, ManualMapOptions, Method};
