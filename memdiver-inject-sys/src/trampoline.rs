//! Pure byte helpers of the injection mechanism (every host).
//!
//! `build_hijack_trampoline` is a byte-for-byte port of the Grimoire
//! injector's builder; `wide`/`normalize_path` are the pure helpers from its
//! `win.rs`. All are host-testable.

use crate::error::SysError;

/// Builds the i686 hijack trampoline (the source's
/// `build_hijack_trampoline`, verbatim): it saves the full register state,
/// calls `start(argument)` as stdcall, restores through the original `EIP`
/// pushed as the return address, marks the context complete and returns.
///
/// # Errors
///
/// Returns `hijack_context_overflow` when the complete-status address
/// (`context + 12`) overflows: the builder is public and must not panic on
/// foreign values (the source used it only with an allocated context).
pub fn build_hijack_trampoline(original_eip: u32, context: u32) -> Result<Vec<u8>, SysError> {
    let complete_address = context.checked_add(12).ok_or_else(|| {
        SysError::msg(
            "hijack_context_overflow",
            "the hijack context address overflowed",
        )
    })?;
    let mut code = vec![0x68];
    code.extend(original_eip.to_le_bytes());
    code.extend([0x60, 0x9c, 0xbb]);
    code.extend(context.to_le_bytes());
    code.extend([
        0x8b, 0x03, // mov eax, [ebx] (function)
        0xff, 0x73, 0x04, // push [ebx + 4] (argument)
        0xff, 0xd0, // call eax (stdcall removes its argument)
        0x89, 0x43, 0x08, // mov [ebx + 8], eax (result)
        0x9d, // popfd
        0x61, // popad
        0xc7, 0x05, // mov dword [context + 12], 1 (complete, registers restored)
    ]);
    code.extend(complete_address.to_le_bytes());
    code.extend([1, 0, 0, 0, 0xc3]);
    Ok(code)
}

/// Encodes `text` as a NUL-terminated UTF-16 string (the source's `wide`).
#[must_use]
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Normalises a path for comparison (the source's `normalize_path`):
/// backslashes, `\\?\` stripped, lowercased.
#[must_use]
pub fn normalize_path(path: &str) -> String {
    let path = path.replace('/', "\\");
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    path.to_lowercase()
}

/// Normalises native wide path units for comparison with the source's rules
/// (backslashes, `\\?\` stripped, ASCII-lowercased). Lossless: distinct
/// native paths never collapse the way lossy strings can.
#[must_use]
pub fn normalize_wide(path: &[u16]) -> Vec<u16> {
    let mut units: Vec<u16> = path
        .iter()
        .map(|unit| {
            if *unit == b'/' as u16 {
                b'\\' as u16
            } else {
                *unit
            }
        })
        .collect();
    let prefix: Vec<u16> = r"\\?\".encode_utf16().collect();
    if units.starts_with(&prefix) {
        units.drain(..prefix.len());
    }
    for unit in &mut units {
        if (b'A' as u16..=b'Z' as u16).contains(unit) {
            *unit += b'a' as u16 - b'A' as u16;
        }
    }
    units
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trampoline_context_overflow_is_rejected() {
        let error = build_hijack_trampoline(0, u32::MAX - 8).expect_err("overflow");
        assert_eq!(error.code, "hijack_context_overflow");
    }

    #[test]
    fn trampoline_restores_through_original_eip_and_uses_stdcall() {
        let code = build_hijack_trampoline(0x1234_5678, 0x8765_4321).expect("trampoline");
        assert_eq!(&code[..5], &[0x68, 0x78, 0x56, 0x34, 0x12]);
        assert_eq!(&code[5..7], &[0x60, 0x9c]);
        assert_eq!(&code[7..11], &[0xbb, 0x21, 0x43, 0x65]);
        assert!(code.ends_with(&[1, 0, 0, 0, 0xc3]));
        assert!(
            code.windows(4)
                .any(|bytes| bytes == [0x9d, 0x61, 0xc7, 0x05])
        );
    }

    #[test]
    fn wide_is_nul_terminated_utf16() {
        assert_eq!(wide("Ab"), vec![0x41, 0x62, 0]);
    }

    #[test]
    fn normalize_path_mirrors_the_source_rules() {
        assert_eq!(
            normalize_path(r"Z:\Games\WoW/Wow.exe"),
            r"z:\games\wow\wow.exe"
        );
        assert_eq!(normalize_path(r"\\?\C:\Games\Wow.exe"), r"c:\games\wow.exe");
    }
}
