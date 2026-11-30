//! Injection methods, execution methods and options (the source's
//! `InjectionMethod`/`ExecutionMethod` enums and defaults).

use std::time::Duration;

use crate::error::InjectError;

/// How the DLL becomes resident in the target (the source's
/// `InjectionMethod`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Method {
    /// Remote `LoadLibraryW` of the DLL path written into the target
    /// (default).
    #[default]
    LoadLibrary,
    /// Explicit PE mapping: headers/sections, relocations, imports, TLS,
    /// entry stub, section protections.
    ManualMap,
}

impl Method {
    /// The stable CLI name (the source's `name`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LoadLibrary => "load-library",
            Self::ManualMap => "manual-map",
        }
    }

    /// Parses a stable CLI name (the source's `parse`; the rejection message
    /// is preserved).
    pub fn from_name(value: &str) -> Result<Self, InjectError> {
        match value {
            "load-library" => Ok(Self::LoadLibrary),
            "manual-map" => Ok(Self::ManualMap),
            _ => Err(InjectError::rejected(
                "invalid_arguments",
                format!("unknown --method {value:?}; expected load-library or manual-map"),
            )),
        }
    }
}

/// How code is executed in the target (the source's `ExecutionMethod`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Execution {
    /// A new remote thread running the entry point (default).
    #[default]
    RemoteThread,
    /// An existing thread redirected through a context-restoring trampoline.
    /// i686 targets only (DL-004); rejected as `Unsupported` on x64.
    HijackThread,
}

impl Execution {
    /// The stable CLI name (the source's `name`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RemoteThread => "remote-thread",
            Self::HijackThread => "hijack-thread",
        }
    }

    /// Parses a stable CLI name (the source's `parse`; the rejection message
    /// is preserved).
    pub fn from_name(value: &str) -> Result<Self, InjectError> {
        match value {
            "remote-thread" => Ok(Self::RemoteThread),
            "hijack-thread" => Ok(Self::HijackThread),
            _ => Err(InjectError::rejected(
                "invalid_arguments",
                format!("unknown --execution {value:?}; expected remote-thread or hijack-thread"),
            )),
        }
    }
}

/// Manual-map tuning (defaults match the Grimoire injector exactly).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ManualMapOptions {
    max_image_bytes: usize,
}

impl Default for ManualMapOptions {
    fn default() -> Self {
        Self {
            max_image_bytes: crate::mapping::MAX_IMAGE_BYTES,
        }
    }
}

impl ManualMapOptions {
    /// Creates default manual-map options (256 MiB input budget).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Caps the accepted DLL size (values above the built-in 256 MiB budget
    /// are clamped to it; the budget rejection is preserved).
    #[must_use]
    pub fn with_max_image_bytes(mut self, max_image_bytes: usize) -> Self {
        self.max_image_bytes = max_image_bytes.min(crate::mapping::MAX_IMAGE_BYTES);
        self
    }

    /// The accepted DLL size cap.
    #[must_use]
    pub const fn max_image_bytes(&self) -> usize {
        self.max_image_bytes
    }
}

/// Injection options (defaults match the Grimoire injector exactly).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InjectOptions {
    load_timeout: Duration,
    manual_map: ManualMapOptions,
}

impl Default for InjectOptions {
    fn default() -> Self {
        Self {
            load_timeout: Duration::from_millis(15_000),
            manual_map: ManualMapOptions::default(),
        }
    }
}

impl InjectOptions {
    /// Creates default options (15 s load timeout, 256 MiB manual-map
    /// budget — the source's `LOAD_TIMEOUT_MS` and `MAX_IMAGE_BYTES`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the completion timeout shared by both execution methods.
    #[must_use]
    pub fn with_load_timeout(mut self, load_timeout: Duration) -> Self {
        self.load_timeout = load_timeout;
        self
    }

    /// Sets the manual-map options.
    #[must_use]
    pub fn with_manual_map(mut self, manual_map: ManualMapOptions) -> Self {
        self.manual_map = manual_map;
        self
    }

    /// The completion timeout.
    #[must_use]
    pub const fn load_timeout(&self) -> Duration {
        self.load_timeout
    }

    /// The manual-map options.
    #[must_use]
    pub const fn manual_map(&self) -> &ManualMapOptions {
        &self.manual_map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_execution_names_and_rejects_unknown_values() {
        assert_eq!(
            Execution::from_name("remote-thread").expect("remote"),
            Execution::RemoteThread
        );
        assert_eq!(
            Execution::from_name("hijack-thread").expect("hijack"),
            Execution::HijackThread
        );
        assert!(Execution::from_name("other").is_err());
    }

    #[test]
    fn parses_method_names_and_rejects_unknown_values() {
        assert_eq!(
            Method::from_name("load-library").expect("load"),
            Method::LoadLibrary
        );
        assert_eq!(
            Method::from_name("manual-map").expect("map"),
            Method::ManualMap
        );
        let error = Method::from_name("other").expect_err("unknown");
        assert_eq!(
            error.to_string(),
            "unknown --method \"other\"; expected load-library or manual-map"
        );
    }

    #[test]
    fn names_round_trip() {
        for method in [Method::LoadLibrary, Method::ManualMap] {
            assert_eq!(Method::from_name(method.name()).expect("name"), method);
        }
        for execution in [Execution::RemoteThread, Execution::HijackThread] {
            assert_eq!(
                Execution::from_name(execution.name()).expect("name"),
                execution
            );
        }
    }

    #[test]
    fn defaults_match_the_source() {
        let options = InjectOptions::new();
        assert_eq!(options.load_timeout(), Duration::from_millis(15_000));
        assert_eq!(options.manual_map().max_image_bytes(), 256 * 1024 * 1024);
        let capped = ManualMapOptions::new().with_max_image_bytes(usize::MAX);
        assert_eq!(capped.max_image_bytes(), 256 * 1024 * 1024);
    }
}
