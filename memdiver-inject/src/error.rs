//! Typed error surface for `memdiver-inject`.
//!
//! The stable `code()` strings match the report codes of the Grimoire
//! injector that this crate replaces (`reports/inj-i1-design/parity.md`
//! section 5), so consumers' reporting survives the migration mechanically.
//! Messages preserve the source's wording wherever the source produced one.

use std::fmt;
use std::path::PathBuf;

use memdiver_image::PeError;

/// An injection failure.
///
/// Every failure keeps the operation context and, where the operating system
/// was involved, the raw OS error code. Failures that leave remote memory in
/// the target say so explicitly (see [`ExecutionError`]).
#[derive(Debug)]
#[non_exhaustive]
pub enum InjectError {
    /// The DLL file could not be read (`manual_read`).
    Io {
        /// The DLL path that failed to read.
        path: PathBuf,
        /// The underlying I/O error.
        source: std::io::Error,
    },
    /// The DLL exceeds the manual-map input budget (`manual_image_too_large`).
    ImageTooLarge,
    /// The DLL is not a parseable PE image (`manual_pe`).
    Pe(PeError),
    /// The image is structurally invalid or uses an unsupported feature
    /// (`manual_pe` and the individual rejection messages of the mapping
    /// core, preserved verbatim from the source).
    Rejected {
        /// Stable report code.
        code: &'static str,
        /// Preserved rejection message.
        reason: String,
        /// Optional underlying cause kept alongside the preserved message.
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// The platform or target cannot perform the requested operation (for
    /// example `Execution::HijackThread` on an x64 target).
    Unsupported {
        /// The operation that is unavailable.
        operation: &'static str,
        /// Why it is unavailable.
        reason: &'static str,
    },
    /// A memory operation on the target failed. The `code` is the source's
    /// stage code for the failing operation (`manual_image_alloc`,
    /// `manual_image_write`, `manual_header_protect`, ...), so error
    /// reporting keeps its granularity.
    Memory {
        /// Stable stage code.
        code: &'static str,
        /// The memdiver error, kept as the source chain with its OS code.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A Win32 operation failed with an OS error code. The code is the
    /// local `GetLastError` on the Windows paths and the *target's*
    /// `GetLastError` on the native Linux -> Wine path (best effort: the
    /// read is a remote call that can be preceded by resolution work).
    Platform {
        /// Stable report code.
        code: &'static str,
        /// Raw operating-system error code.
        os_code: u32,
    },
    /// The mapped image's entry point reported failure
    /// (`manual_entry_failed`: the runtime's `DLL_PROCESS_ATTACH`
    /// initialization returned false). The image stays mapped and its
    /// allocations are intentionally kept for inspection.
    Entry,
    /// Executing code in the target failed; see [`ExecutionError`] for the
    /// target-state consequences.
    Execution(ExecutionError),
}

/// A failure of remote execution (remote thread or hijacked thread).
///
/// This is the one failure class that can leave the target in a bad state:
/// when `allocations_kept` is `true` the remote memory was intentionally
/// left allocated because a remote thread may still be executing it — it is
/// reported, never silently leaked, and never freed underneath a possibly
/// running thread. When `argument_in_use` is `true` the call's remote
/// argument allocation must not be freed by the caller either.
#[derive(Debug)]
pub struct ExecutionError {
    code: &'static str,
    message: String,
    argument_in_use: bool,
    allocations_kept: bool,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl ExecutionError {
    /// Creates an execution error with the source's stable code and message.
    #[must_use]
    pub fn new(
        code: &'static str,
        message: impl Into<String>,
        argument_in_use: bool,
        allocations_kept: bool,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            argument_in_use,
            allocations_kept,
            source: None,
        }
    }

    /// Creates an execution error that keeps the mechanism failure in the
    /// source chain (composite failures keep both causes, see
    /// [`BothCauses`]).
    #[must_use]
    pub fn with_source(
        code: &'static str,
        message: impl Into<String>,
        argument_in_use: bool,
        allocations_kept: bool,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            argument_in_use,
            allocations_kept,
            source: Some(source.into()),
        }
    }

    /// The stable report code (for example `remote_thread_timeout`,
    /// `hijack_timeout`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// The preserved message (the source's wording).
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Whether the call's remote argument allocation may still be in use and
    /// must not be freed.
    #[must_use]
    pub const fn argument_in_use(&self) -> bool {
        self.argument_in_use
    }

    /// Whether remote allocations were intentionally kept because a remote
    /// thread may still be executing them.
    #[must_use]
    pub const fn allocations_kept(&self) -> bool {
        self.allocations_kept
    }
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ExecutionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|source| source.as_ref() as _)
    }
}

impl InjectError {
    /// Wraps a failed `memdiver` operation with its stage code.
    #[must_use]
    pub fn memory(
        code: &'static str,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Memory {
            code,
            source: Box::new(source),
        }
    }

    /// The failure's message text without its stage code, as the source's
    /// report field carried it (`report.message`) — used when composing the
    /// source's wrapping messages (`load dependency ...`, `refresh modules:`).
    #[must_use]
    pub fn message_text(&self) -> String {
        match self {
            Self::Io { source, .. } => format!("read DLL: {source}"),
            Self::ImageTooLarge => "the DLL exceeds the manual-map input budget".to_owned(),
            Self::Pe(error) => error.to_string(),
            Self::Rejected { reason, .. } => reason.clone(),
            Self::Unsupported { operation, reason } => {
                format!("{operation} is unsupported: {reason}")
            }
            Self::Memory { source, .. } => source.to_string(),
            Self::Platform { os_code, .. } => format!("Win32 error {os_code} ({os_code:#x})"),
            Self::Entry => {
                "the runtime's DLL_PROCESS_ATTACH initialization returned false".to_owned()
            }
            Self::Execution(error) => error.message().to_owned(),
        }
    }

    /// The stable report code of this failure (parity list section 5).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "manual_read",
            Self::ImageTooLarge => "manual_image_too_large",
            Self::Pe(_) => "manual_pe",
            Self::Rejected { code, .. } => code,
            Self::Unsupported { .. } => "unsupported",
            Self::Memory { code, .. } => code,
            Self::Platform { code, .. } => code,
            Self::Entry => "manual_entry_failed",
            Self::Execution(error) => error.code(),
        }
    }

    /// Creates a rejection with a preserved message (the mapping core's
    /// rejection texts).
    #[must_use]
    pub fn rejected(code: &'static str, reason: impl Into<String>) -> Self {
        Self::Rejected {
            code,
            reason: reason.into(),
            source: None,
        }
    }

    /// A preserved rejection message with an underlying cause kept in the
    /// source chain (composite failures keep both).
    #[must_use]
    pub fn rejected_with_source(
        code: &'static str,
        reason: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Rejected {
            code,
            reason: reason.into(),
            source: Some(Box::new(source)),
        }
    }
}

impl fmt::Display for InjectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { source, .. } => {
                write!(formatter, "read DLL: {source}")
            }
            Self::ImageTooLarge => {
                formatter.write_str("the DLL exceeds the manual-map input budget")
            }
            Self::Pe(error) => write!(formatter, "{error}"),
            Self::Rejected { reason, .. } => formatter.write_str(reason),
            Self::Unsupported { operation, reason } => {
                write!(formatter, "{operation} is unsupported: {reason}")
            }
            Self::Memory { code, source } => write!(formatter, "{code}: {source}"),
            Self::Platform { code, os_code } => {
                write!(formatter, "{code}: Win32 error {os_code} ({os_code:#x})")
            }
            Self::Entry => formatter
                .write_str("the runtime's DLL_PROCESS_ATTACH initialization returned false"),
            Self::Execution(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for InjectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Pe(error) => Some(error),
            Self::Memory { source, .. } => Some(source.as_ref()),
            Self::Rejected {
                source: Some(source),
                ..
            } => Some(source.as_ref()),
            Self::Execution(error) => Some(error),
            _ => None,
        }
    }
}

/// Two causes of one failure (composite failures keep both).
#[derive(Debug)]
pub struct BothCauses {
    first: Box<dyn std::error::Error + Send + Sync>,
    second: Box<dyn std::error::Error + Send + Sync>,
}

impl BothCauses {
    /// Pairs both causes of a composite failure.
    #[must_use]
    pub fn new(
        first: impl std::error::Error + Send + Sync + 'static,
        second: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            first: Box::new(first),
            second: Box::new(second),
        }
    }
}

impl fmt::Display for BothCauses {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}; additionally: {}", self.first, self.second)
    }
}

impl std::error::Error for BothCauses {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.first.as_ref() as _)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_match_the_stable_report_codes() {
        assert_eq!(
            InjectError::Io {
                path: PathBuf::from("x.dll"),
                source: std::io::Error::other("boom"),
            }
            .code(),
            "manual_read"
        );
        assert_eq!(InjectError::ImageTooLarge.code(), "manual_image_too_large");
        assert_eq!(
            InjectError::rejected("manual_pe", "the selected image is not a DLL").code(),
            "manual_pe"
        );
        assert_eq!(
            InjectError::memory(
                "manual_image_alloc",
                memdiver::Error::Unsupported {
                    operation: "test",
                    reason: "test",
                },
            )
            .code(),
            "manual_image_alloc"
        );
        assert_eq!(
            InjectError::Platform {
                code: "hijack_alloc",
                os_code: 8,
            }
            .code(),
            "hijack_alloc"
        );
        assert_eq!(InjectError::Entry.code(), "manual_entry_failed");
        let execution = ExecutionError::new(
            "remote_thread_timeout",
            "remote thread wait returned 0x102; argument memory was left allocated",
            true,
            true,
        );
        assert_eq!(execution.code(), "remote_thread_timeout");
        assert!(execution.argument_in_use());
        assert!(execution.allocations_kept());
        assert_eq!(
            InjectError::Execution(execution).code(),
            "remote_thread_timeout"
        );
    }

    #[test]
    fn displays_keep_the_source_wording() {
        let rejected = InjectError::rejected("manual_pe", "the selected image is not a DLL");
        assert_eq!(rejected.to_string(), "the selected image is not a DLL");
        let platform = InjectError::Platform {
            code: "manual_image_alloc",
            os_code: 8,
        };
        assert_eq!(
            platform.to_string(),
            "manual_image_alloc: Win32 error 8 (0x8)"
        );
        assert_eq!(
            InjectError::Entry.to_string(),
            "the runtime's DLL_PROCESS_ATTACH initialization returned false"
        );
    }
}
