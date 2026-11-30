//! Unsafe platform mechanism for [`memdiver-inject`](https://docs.rs/memdiver-inject).
//!
//! This crate owns the thread-control mechanics injection needs beyond a plain
//! remote call: remote-thread execution (`CreateRemoteThread`) and i686 thread
//! hijacking with a generated trampoline, plus the local-loader helpers and
//! file-identity calls of the import pipeline. It deliberately contains no
//! injection policy; `memdiver-inject` validates and orchestrates, this crate
//! performs the platform calls. Every remote memory operation goes through
//! `memdiver::Process`; there are no private `VirtualAllocEx`/
//! `WriteProcessMemory` wrappers where memdiver has them.
//!
//! Every `unsafe` block carries a `// SAFETY:` comment naming the invariant it
//! relies on. Errors keep the source's stable codes, messages and raw OS
//! error codes.
//!
//! The Windows mechanism (`InjectorHandle`) is available only when compiled
//! for Windows; the byte builders and path helpers are host-testable
//! everywhere.

mod error;
mod trampoline;
#[cfg(windows)]
mod windows;

pub use error::{CallFailure, FileIdentity, LocalModule, SysError};
pub use trampoline::{build_hijack_trampoline, normalize_path, normalize_wide, wide};
#[cfg(windows)]
pub use windows::{
    InjectorHandle, KeepableAllocation, VirtualRegion, file_identity, get_proc_address_name,
    get_proc_address_ordinal, load_library_local, load_library_w_address, module_file_name,
    module_from_address, virtual_query,
};
