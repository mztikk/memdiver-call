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
//! The stable error codes ([`InjectError::code`]) match the report codes of
//! the Grimoire injector this crate replaces; `reports/inj-i1-design/parity.md`
//! is the behavioural contract.
//!
//! # Status
//!
//! Under construction (extraction work package 3). The pure mapping core and
//! the error surface are in place; the injection orchestration and execution
//! methods arrive in `inj-i3-windows-mechanism`. The public API is not stable
//! yet.

#![forbid(unsafe_code)]

mod entry;
mod error;
mod mapping;
#[cfg(test)]
mod test_image;

pub use entry::{build_entry_stub, build_entry_stub_x64};
pub use error::{ExecutionError, InjectError};
pub use mapping::{
    ImageInfo, ImportEntry, ImportKind, ImportPlan, MappedImage, MappingError, SectionProtection,
    TlsInfo, import_plan, section_protection,
};
