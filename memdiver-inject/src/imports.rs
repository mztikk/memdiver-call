//! Import resolution (the source's `ImportResolver`).
//!
//! The source's strategy is preserved exactly: load each dependency in the
//! target first, load it locally in the injector, resolve exports locally and
//! verify each resolved procedure against the module loaded at the same base
//! in the target ("modules must be loaded at the same base locally and
//! remotely") before writing its address into the IAT. Windows only (the
//! local-load pipeline needs a Windows loader).

use std::ffi::CString;

use memdiver::{Module, Process};
use memdiver_inject_sys as sys;

use crate::error::InjectError;
use crate::inject::{RemoteCall, remote_load_library, same_file, same_file_identity};
use crate::mapping::{ImportDescriptor, ImportKind, ImportTable, MappedImage};

/// Resolves the imports of a mapped image (the source's `ImportResolver`).
pub(crate) struct ImportResolver<'a> {
    process: &'a Process,
    load_library: u64,
    executor: &'a mut dyn RemoteCall,
    remote_modules: Vec<Module>,
    verified: Vec<(Vec<u16>, u64)>,
}

impl<'a> ImportResolver<'a> {
    pub(crate) fn new(
        process: &'a Process,
        load_library: u64,
        executor: &'a mut dyn RemoteCall,
    ) -> Self {
        Self {
            process,
            load_library,
            executor,
            remote_modules: Vec::new(),
            verified: Vec::new(),
        }
    }

    /// Resolves every import of `image` and patches its IAT slots (the
    /// source's `resolve`, same per-descriptor order: read the descriptor,
    /// load the dependency in the target, refresh the module list, walk the
    /// thunk table, resolve and write each entry). Errors preserve the
    /// source's messages and carry the `manual_import` code; wrapped
    /// failures keep the inner cause in the source chain and compose with
    /// the source's message-only text (its `report.message`).
    pub(crate) fn resolve(&mut self, image: &mut MappedImage) -> Result<(), InjectError> {
        let mut table = ImportTable::new(image)
            .map_err(|error| InjectError::rejected("manual_import", error.to_string()))?;
        while let Some(descriptor) = table
            .next_descriptor(image)
            .map_err(|error| InjectError::rejected("manual_import", error.to_string()))?
        {
            let local = self.load_dependency(&descriptor)?;
            let plan = descriptor
                .plan(image)
                .map_err(|error| InjectError::rejected("manual_import", error.to_string()))?;
            for entry in &plan.entries {
                let address = match &entry.kind {
                    ImportKind::Ordinal(ordinal) => sys::get_proc_address_ordinal(local, *ordinal)
                        .map_err(|error| {
                            InjectError::rejected_with_source(
                                "manual_import",
                                error.message().to_owned(),
                                error,
                            )
                        })?,
                    ImportKind::Named(name) => {
                        let name = CString::new(name.as_str()).map_err(|_| {
                            InjectError::rejected("manual_import", "import name contains NUL")
                        })?;
                        sys::get_proc_address_name(local, &name).map_err(|error| {
                            InjectError::rejected_with_source(
                                "manual_import",
                                error.message().to_owned(),
                                error,
                            )
                        })?
                    }
                };
                let value = self
                    .verify_procedure(address)
                    .map_err(|error| error.into_inject("manual_import"))?;
                image
                    .write_iat_slot(entry.iat_offset, value)
                    .map_err(|error| InjectError::rejected("manual_import", error.to_string()))?;
            }
        }
        Ok(())
    }

    /// The source's per-dependency step: load the dependency in the target,
    /// load it locally (the import-resolution strategy runs each dependency's
    /// `DllMain` in the injector process), refresh the module list, and
    /// return the local module. The source's `load dependency ...` and
    /// `refresh modules:` messages are preserved and the inner cause is kept.
    fn load_dependency(
        &mut self,
        descriptor: &ImportDescriptor,
    ) -> Result<sys::LocalModule, InjectError> {
        let dll = &descriptor.dll;
        let path_wide: Vec<u16> = dll.encode_utf16().collect();
        remote_load_library(
            self.process,
            self.executor,
            self.load_library,
            &path_wide,
            true,
        )
        .map_err(|error| {
            let reason = format!("load dependency {dll}: {}", error.message_text());
            InjectError::rejected_with_source("manual_import", reason, error)
        })?;
        let local = load_local(dll).map_err(|error| {
            InjectError::rejected_with_source("manual_import", error.message().to_owned(), error)
        })?;
        self.remote_modules = self.process.modules().map_err(|source| {
            let reason = format!("refresh modules: {source}");
            InjectError::rejected_with_source("manual_import", reason, source)
        })?;
        Ok(local)
    }

    /// Resolves a named export against the injector's own `kernel32` (the
    /// source's `resolve_named(kernel, ...)` for `TlsAlloc`, wrapped with the
    /// `manual_tls` code by this method as the source's caller did). Full-width
    /// for the PE32+ context slots; loader failures keep their OS codes.
    pub(crate) fn resolve_named(&mut self, name: &CString) -> Result<u64, InjectError> {
        let kernel = load_local("kernel32.dll").map_err(|error| {
            InjectError::rejected_with_source("manual_tls", error.message().to_owned(), error)
        })?;
        let address = sys::get_proc_address_name(kernel, name).map_err(|error| {
            InjectError::rejected_with_source("manual_tls", error.message().to_owned(), error)
        })?;
        self.verify_procedure(address)
            .map_err(|error| error.into_inject("manual_tls"))
    }

    /// The source's `verify_procedure`: identify the local module of the
    /// resolved address, match it against the same module in the target and
    /// require the address to lie inside the remote module. Full-width
    /// comparisons on x64 (never truncated — the i386 truncation could
    /// falsely equate different bases). Identity is decided on the native
    /// wide paths, never on lossy display strings; sys failures keep their
    /// Win32 codes and typed causes.
    fn verify_procedure(&mut self, address: usize) -> Result<u64, VerifyError> {
        use std::os::windows::ffi::OsStrExt;

        let module = sys::module_from_address(address).map_err(VerifyError::Sys)?;
        let path = sys::module_file_name(module).map_err(VerifyError::Sys)?;
        let display = String::from_utf16_lossy(&path);
        let local_base = module.raw() as u64;
        if let Some((_, known_base)) = self
            .verified
            .iter()
            .find(|(known, _)| same_file(known, &path))
        {
            // The cache key is file identity, not raw bytes, and the
            // refreshed snapshot must still show this file at this base (the
            // base may have been reused by a different module).
            if *known_base != local_base
                || !entry_still_matches(&self.remote_modules, local_base, &path)
            {
                return Err(VerifyError::Message(
                    "an import module changed base during resolution".to_owned(),
                ));
            }
        } else {
            let remote = self
                .remote_modules
                .iter()
                .find(|candidate| {
                    let module_wide: Vec<u16> =
                        candidate.path().as_os_str().encode_wide().collect();
                    same_file(&module_wide, &path)
                })
                .ok_or_else(|| {
                    VerifyError::Message(format!("remote import module {display:?} was not found"))
                })?;
            if remote.base().get() != local_base {
                return Err(VerifyError::Message(format!(
                    "local/remote base mismatch for {display:?}: {local_base:#x} != {:#x}",
                    remote.base().get()
                )));
            }
            self.verified.push((path.clone(), remote.base().get()));
        }
        let remote = self
            .remote_modules
            .iter()
            .find(|candidate| candidate.base().get() == local_base)
            .ok_or_else(|| VerifyError::Message("remote import base disappeared".to_owned()))?;
        let offset = (address as u64).checked_sub(local_base).ok_or_else(|| {
            VerifyError::Message("resolved import precedes its module".to_owned())
        })?;
        if offset >= remote.size() {
            return Err(VerifyError::Message(
                "resolved import is outside the remote module".to_owned(),
            ));
        }
        Ok(address as u64)
    }
}

/// Whether the current module snapshot still shows `path`'s file at
/// `local_base` (a cached entry must survive refreshes by identity, not
/// just by base and size).
fn entry_still_matches(snapshot: &[Module], local_base: u64, path: &[u16]) -> bool {
    use std::os::windows::ffi::OsStrExt;

    // Execution boundary: identity only (a case-only lexical match can name
    // a different file in a case-sensitive directory).
    snapshot.iter().any(|module| {
        module.base().get() == local_base && {
            let module_wide: Vec<u16> = module.path().as_os_str().encode_wide().collect();
            same_file_identity(&module_wide, path)
        }
    })
}

/// A `verify_procedure` failure: the source's message-only rejections, or a
/// sys failure whose Win32 code and typed cause are kept (composite
/// failures keep both causes).
enum VerifyError {
    /// The source's plain-string rejection.
    Message(String),
    /// A local-loader/verification call with its OS code and cause.
    Sys(sys::SysError),
}

impl VerifyError {
    fn into_inject(self, code: &'static str) -> InjectError {
        match self {
            Self::Message(reason) => InjectError::rejected(code, reason),
            Self::Sys(error) => {
                InjectError::rejected_with_source(code, error.message().to_owned(), error)
            }
        }
    }
}

/// The source's `load_local` (references are kept so resolved exports remain
/// valid).
///
/// Trust boundary (DL-008): `name` comes from the input PE and resolves
/// through the standard loader search order, and loading it runs the
/// dependency's `DllMain` in the injector process. The [`crate::TrustedDll`]
/// declaration is not validation: the caller must control the dependency
/// resolution context (the files and search order the loader will see)
/// before enabling in-process loads.
fn load_local(name: &str) -> Result<sys::LocalModule, sys::SysError> {
    sys::load_library_local(&sys::wide(name))
}

#[cfg(test)]
mod tests {
    use std::os::windows::ffi::OsStrExt;

    use super::*;

    fn own_modules() -> Vec<Module> {
        Process::open(std::process::id())
            .expect("own process")
            .modules()
            .expect("modules")
    }

    fn module_path(modules: &[Module], name: &str) -> Vec<u16> {
        modules
            .iter()
            .find(|module| {
                module
                    .path()
                    .file_name()
                    .map(|file| file.to_string_lossy().eq_ignore_ascii_case(name))
                    .unwrap_or(false)
            })
            .expect("module")
            .path()
            .as_os_str()
            .encode_wide()
            .collect()
    }

    #[test]
    fn same_file_accepts_two_names_for_one_file() {
        let dir = std::env::current_dir().expect("cwd");
        let plain = dir.join("alias_probe_file");
        let other = dir.join("alias_probe_other");
        std::fs::write(&plain, b"x").expect("write");
        std::fs::write(&other, b"y").expect("write");
        let plain_wide: Vec<u16> = plain.as_os_str().encode_wide().collect();
        let alias = dir.join(".").join("alias_probe_file");
        let alias_wide: Vec<u16> = alias.as_os_str().encode_wide().collect();
        let other_wide: Vec<u16> = other.as_os_str().encode_wide().collect();
        // The alias normalises differently but is the same file: only the
        // handle-identity fallback can match it.
        assert_ne!(
            sys::normalize_wide(&plain_wide),
            sys::normalize_wide(&alias_wide)
        );
        assert!(
            same_file(&plain_wide, &alias_wide),
            "two names for one file must match by identity"
        );
        assert!(!same_file(&plain_wide, &other_wide));
        std::fs::remove_file(&plain).ok();
        std::fs::remove_file(&other).ok();
    }

    #[test]
    fn entry_still_matches_rejects_a_reused_base() {
        let modules = own_modules();
        let k32 = module_path(&modules, "kernel32.dll");
        let k32_base = modules
            .iter()
            .find(|module| {
                module
                    .path()
                    .file_name()
                    .map(|file| file.to_string_lossy().eq_ignore_ascii_case("kernel32.dll"))
                    .unwrap_or(false)
            })
            .expect("kernel32 module")
            .base()
            .get();
        // Positive: the real module at its own base with its own path.
        assert!(entry_still_matches(&modules, k32_base, &k32));
        // Negative: kernel32's base claimed by ntdll's path (the replaced
        // entry case after a module-list refresh).
        let ntdll = module_path(&modules, "ntdll.dll");
        assert!(!entry_still_matches(&modules, k32_base, &ntdll));
    }

    #[test]
    fn load_local_rejects_unterminated_names() {
        assert!(sys::load_library_local(&[]).is_err());
    }
}
