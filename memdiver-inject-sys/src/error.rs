//! Shared types of the injection mechanism (every host).
//!
//! Errors keep the source's stable report codes, its message wording and raw
//! OS error codes; see `reports/inj-i1-design/parity.md` sections 3 and 5.

use std::fmt;

/// A mechanism failure with the source's stable report code, its preserved
/// message, the raw operating-system error code when one applies, and the
/// underlying cause when the failure wraps another error (composite failures
/// keep both causes).
#[derive(Debug)]
pub struct SysError {
    /// Stable report code (for example `remote_thread`, `hijack_alloc`).
    pub code: &'static str,
    /// Raw Win32/errno value (0 when the failure had no OS code).
    pub os_code: u32,
    /// The preserved message (the source's wording).
    message: String,
    /// The underlying cause, when the failure wraps another error.
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl SysError {
    /// A failure with only a stable code and message.
    #[must_use]
    pub fn msg(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            os_code: 0,
            message: message.into(),
            source: None,
        }
    }

    /// A pure Win32 failure (the source's `win32_error`: `Win32 error N
    /// (0xN)`).
    #[must_use]
    pub fn os(code: &'static str, os_code: u32) -> Self {
        Self {
            code,
            os_code,
            message: format!("Win32 error {os_code} ({os_code:#x})"),
            source: None,
        }
    }

    /// A Win32 failure with a custom preserved message.
    #[must_use]
    pub fn os_msg(code: &'static str, os_code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            os_code,
            message: message.into(),
            source: None,
        }
    }

    /// A failure whose message carries another error's context, keeping the
    /// cause in the source chain.
    #[must_use]
    pub fn with_source(
        code: &'static str,
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            code,
            os_code: 0,
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }

    /// Re-labels the failure with a different stable code, keeping the OS
    /// code, message and cause (the source renamed codes per call site).
    #[must_use]
    pub fn recode(self, code: &'static str) -> Self {
        Self { code, ..self }
    }

    /// The preserved message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for SysError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for SysError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|source| source.as_ref() as _)
    }
}

/// A failed remote call that may still be executing in the target.
///
/// `argument_in_use` is the source's `CallFailure::argument_in_use`: the
/// call's remote argument allocation may still be referenced by a running
/// thread and must not be freed.
#[derive(Debug)]
pub struct CallFailure {
    /// What failed (code and message preserved from the source).
    pub error: SysError,
    /// Whether the remote argument allocation may still be in use.
    pub argument_in_use: bool,
}

impl CallFailure {
    /// Creates a call failure.
    #[must_use]
    pub const fn new(error: SysError, argument_in_use: bool) -> Self {
        Self {
            error,
            argument_in_use,
        }
    }
}

impl fmt::Display for CallFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(formatter)
    }
}

impl std::error::Error for CallFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

/// An opaque handle to a module loaded in the injector's own process (the
/// source's local-load import pipeline).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalModule(pub(crate) usize);

impl LocalModule {
    /// The raw module handle value.
    #[must_use]
    pub const fn raw(self) -> usize {
        self.0
    }
}

/// File identity from `GetFileInformationByHandle` (the source's
/// `file_identity` tuple).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileIdentity {
    /// Volume serial number.
    pub volume: u32,
    /// File index (high/low joined).
    pub index: u64,
    /// File size.
    pub size: u64,
    /// Last write time (Win32 `FILETIME`).
    pub last_write: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_keep_the_code_the_message_and_the_raw_os_value() {
        let error = SysError::os("remote_thread", 5);
        assert_eq!(error.code, "remote_thread");
        assert_eq!(error.os_code, 5);
        assert_eq!(error.to_string(), "Win32 error 5 (0x5)");
        let rich = SysError::msg("hijack_no_thread", "the target has no hijackable thread");
        assert_eq!(rich.os_code, 0);
        assert_eq!(rich.to_string(), "the target has no hijackable thread");
        let failure = CallFailure::new(SysError::msg("x", "y"), true);
        assert!(failure.argument_in_use);
        assert_eq!(failure.to_string(), "y");
    }

    #[test]
    fn composite_failures_keep_both_causes() {
        let cause = std::io::Error::other("inner");
        let error = SysError::with_source("hijack_alloc", "remote allocation failed", cause);
        assert!(std::error::Error::source(&error).is_some());
        assert_eq!(error.to_string(), "remote allocation failed");
        let recoded = error.recode("manual_image_alloc");
        assert_eq!(recoded.code, "manual_image_alloc");
        assert!(std::error::Error::source(&recoded).is_some());
    }
}
