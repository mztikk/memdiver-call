//! 32-bit Windows argument layout, including 64-bit stack arguments.
//!
//! The x86 Microsoft ABI passes 64-bit integer arguments as two 32-bit stack
//! slots, low-order first. Microsoft documents that the x86 compiler does not
//! automatically 8-byte-align types larger than four bytes on the stack, so the
//! slots follow each other without padding. Register arguments (`this` in
//! `ECX`, or the first two `fastcall` arguments) are 32-bit; a wide register
//! argument is rejected.

use crate::error::SysError;
use crate::{Abi, MAX_ARGUMENTS};

/// The most stack slots a call can use: every argument 64-bit.
pub(crate) const MAX_STACK_SLOTS: usize = 2 * MAX_ARGUMENTS;

/// The calling convention of a 32-bit Windows function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum X86Abi {
    /// All arguments on the stack; the caller cleans up.
    Cdecl,
    /// All arguments on the stack; the callee cleans up.
    Stdcall,
    /// `this` in `ECX`; the remaining arguments on the stack.
    Thiscall,
    /// First two arguments in `ECX`/`EDX`; the remainder on the stack.
    Fastcall,
}

impl From<Abi> for X86Abi {
    fn from(abi: Abi) -> Self {
        match abi {
            Abi::Auto | Abi::Cdecl => Self::Cdecl,
            Abi::Stdcall => Self::Stdcall,
            Abi::Thiscall => Self::Thiscall,
            Abi::Fastcall => Self::Fastcall,
        }
    }
}

/// The resolved register and stack placement of a call.
///
/// The stack slots live in a fixed array, so building a layout never
/// allocates; an in-process call made from inside a hook relies on that.
#[derive(Clone, Copy, Debug)]
pub(crate) struct X86Layout {
    /// Value for `ECX`, if the convention uses it.
    pub(crate) ecx: Option<u32>,
    /// Value for `EDX`, if the convention uses it.
    pub(crate) edx: Option<u32>,
    slots: [u32; MAX_STACK_SLOTS],
    len: usize,
}

impl X86Layout {
    /// Dwords written at `[ESP]`, `[ESP+4]`, ... before the `call`; the callee
    /// sees them at `[ESP+4]` and later.
    pub(crate) fn stack(&self) -> &[u32] {
        self.slots.get(..self.len).unwrap_or(&[])
    }

    /// Appends one stack dword.
    fn push(&mut self, value: u32) -> Result<(), X86Error> {
        let slot = self
            .slots
            .get_mut(self.len)
            .ok_or(X86Error::Count(MAX_ARGUMENTS))?;
        *slot = value;
        self.len += 1;
        Ok(())
    }
}

impl PartialEq for X86Layout {
    fn eq(&self, other: &Self) -> bool {
        self.ecx == other.ecx && self.edx == other.edx && self.stack() == other.stack()
    }
}

impl Eq for X86Layout {}

/// Why a 32-bit argument list cannot be laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum X86Error {
    /// A wide-argument index is not a valid argument index.
    Index(usize),
    /// A wide-argument index appears twice.
    Duplicate(usize),
    /// A register argument (`this` or a `fastcall` argument) is 64-bit.
    WideRegister,
    /// A non-wide argument does not fit in 32 bits.
    NarrowValue(usize),
    /// More arguments than [`MAX_ARGUMENTS`]; the value is the first index
    /// past the limit.
    Count(usize),
}

impl From<X86Error> for SysError {
    fn from(error: X86Error) -> Self {
        match error {
            X86Error::Index(index) => Self::InvalidArgument {
                index,
                reason: "the wide-argument index is out of range",
            },
            X86Error::Duplicate(index) => Self::InvalidArgument {
                index,
                reason: "the wide-argument index is repeated",
            },
            X86Error::NarrowValue(index) => Self::InvalidArgument {
                index,
                reason: "the value does not fit in a 32-bit argument slot",
            },
            X86Error::Count(index) => Self::InvalidArgument {
                index,
                reason: "at most six arguments are supported",
            },
            X86Error::WideRegister => Self::Unsupported {
                operation: "remote call",
                reason: "64-bit register arguments are not supported; only stack arguments may be wide",
            },
        }
    }
}

/// Builds the register and stack placement for `abi`.
///
/// `wide` lists the indices of 64-bit arguments.
pub(crate) fn build(abi: X86Abi, values: &[u64], wide: &[usize]) -> Result<X86Layout, X86Error> {
    if values.len() > MAX_ARGUMENTS {
        return Err(X86Error::Count(MAX_ARGUMENTS));
    }
    let mut is_wide = [false; MAX_ARGUMENTS];
    let flags = is_wide.get_mut(..values.len()).unwrap_or(&mut []);
    for &index in wide {
        let slot = flags.get_mut(index).ok_or(X86Error::Index(index))?;
        if *slot {
            return Err(X86Error::Duplicate(index));
        }
        *slot = true;
    }
    build_flags(abi, values, flags)
}

/// Builds the placement from one wide flag per argument.
///
/// `wide` must have one entry per value; a shorter list treats the missing
/// arguments as 32-bit.
pub(crate) fn build_flags(
    abi: X86Abi,
    values: &[u64],
    wide: &[bool],
) -> Result<X86Layout, X86Error> {
    if values.len() > MAX_ARGUMENTS {
        return Err(X86Error::Count(MAX_ARGUMENTS));
    }
    let is_wide = |index: usize| wide.get(index).copied().unwrap_or(false);

    let mut layout = X86Layout {
        ecx: None,
        edx: None,
        slots: [0; MAX_STACK_SLOTS],
        len: 0,
    };
    let stack_start = match abi {
        X86Abi::Cdecl | X86Abi::Stdcall => 0,
        X86Abi::Thiscall => {
            if let Some(this) = values.first() {
                layout.ecx = Some(narrow(*this, is_wide(0), 0)?);
            }
            1
        }
        X86Abi::Fastcall => {
            if let Some(first) = values.first() {
                layout.ecx = Some(narrow(*first, is_wide(0), 0)?);
            }
            if let Some(second) = values.get(1) {
                layout.edx = Some(narrow(*second, is_wide(1), 1)?);
            }
            2
        }
    };
    for (index, value) in values.iter().enumerate().skip(stack_start) {
        if is_wide(index) {
            layout.push(*value as u32)?;
            layout.push((*value >> 32) as u32)?;
        } else {
            layout.push(narrow(*value, false, index)?)?;
        }
    }
    Ok(layout)
}

/// Returns a 32-bit value or reports that it does not fit.
///
/// A register argument declared wide is refused whatever its value.
fn narrow(value: u64, wide: bool, index: usize) -> Result<u32, X86Error> {
    if wide {
        return Err(X86Error::WideRegister);
    }
    u32::try_from(value).map_err(|_| X86Error::NarrowValue(index))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_maps_to_x86_conventions() {
        assert_eq!(X86Abi::from(Abi::Auto), X86Abi::Cdecl);
        assert_eq!(X86Abi::from(Abi::Cdecl), X86Abi::Cdecl);
        assert_eq!(X86Abi::from(Abi::Stdcall), X86Abi::Stdcall);
        assert_eq!(X86Abi::from(Abi::Thiscall), X86Abi::Thiscall);
        assert_eq!(X86Abi::from(Abi::Fastcall), X86Abi::Fastcall);
    }

    #[test]
    fn layout_errors_map_to_mechanism_errors() {
        assert!(matches!(
            SysError::from(X86Error::Index(9)),
            SysError::InvalidArgument { index: 9, .. }
        ));
        assert!(matches!(
            SysError::from(X86Error::WideRegister),
            SysError::Unsupported { .. }
        ));
    }

    #[test]
    fn cdecl_places_narrow_arguments_in_order() {
        let layout = build(X86Abi::Cdecl, &[1, 2, 3], &[]).expect("layout");
        assert_eq!(layout.ecx, None);
        assert_eq!(layout.edx, None);
        assert_eq!(layout.stack(), [1, 2, 3]);
    }

    #[test]
    fn cdecl_places_wide_arguments_low_then_high() {
        let layout = build(X86Abi::Cdecl, &[0x1122_3344_5566_7788, 0x99], &[0]).expect("layout");
        assert_eq!(layout.stack(), [0x5566_7788, 0x1122_3344, 0x99]);
    }

    #[test]
    fn thiscall_takes_this_from_ecx() {
        let layout = build(X86Abi::Thiscall, &[0xAA, 1, 2], &[]).expect("layout");
        assert_eq!(layout.ecx, Some(0xAA));
        assert_eq!(layout.edx, None);
        assert_eq!(layout.stack(), [1, 2]);
    }

    #[test]
    fn thiscall_wide_fields_follow_this() {
        // CSimpleTop::SendMovementUpdate-like: this, uint64 transport, uint8 seat.
        let layout =
            build(X86Abi::Thiscall, &[0x1000, 0x0000_0002_0000_0003, 7], &[1]).expect("layout");
        assert_eq!(layout.ecx, Some(0x1000));
        assert_eq!(layout.stack(), [3, 2, 7]);
    }

    #[test]
    fn fastcall_uses_both_register_arguments() {
        let layout = build(X86Abi::Fastcall, &[0x11, 0x22, 3, 4], &[]).expect("layout");
        assert_eq!(layout.ecx, Some(0x11));
        assert_eq!(layout.edx, Some(0x22));
        assert_eq!(layout.stack(), [3, 4]);
    }

    #[test]
    fn wide_register_arguments_are_rejected() {
        assert_eq!(
            build(X86Abi::Thiscall, &[1, 2], &[0]),
            Err(X86Error::WideRegister)
        );
        assert_eq!(
            build(X86Abi::Fastcall, &[1, 2], &[1]),
            Err(X86Error::WideRegister)
        );
    }

    #[test]
    fn narrow_values_must_fit() {
        assert_eq!(
            build(X86Abi::Cdecl, &[u64::from(u32::MAX) + 1], &[]),
            Err(X86Error::NarrowValue(0))
        );
        assert_eq!(
            build(X86Abi::Cdecl, &[0x1_0000_0005], &[0]).map(|l| l.stack().to_vec()),
            Ok(vec![5, 1])
        );
    }

    #[test]
    fn six_wide_arguments_fill_every_slot_and_seven_are_refused() {
        let values = [u64::MAX; MAX_ARGUMENTS];
        let wide: Vec<usize> = (0..MAX_ARGUMENTS).collect();
        let layout = build(X86Abi::Cdecl, &values, &wide).expect("layout");
        assert_eq!(layout.stack().len(), MAX_STACK_SLOTS);
        assert_eq!(
            build(X86Abi::Cdecl, &[0; MAX_ARGUMENTS + 1], &[]),
            Err(X86Error::Count(MAX_ARGUMENTS))
        );
        assert!(matches!(
            SysError::from(X86Error::Count(MAX_ARGUMENTS)),
            SysError::InvalidArgument {
                index: MAX_ARGUMENTS,
                ..
            }
        ));
    }

    #[test]
    fn flags_and_indices_build_the_same_layout() {
        let values = [0xAA, 0x1_0000_0002, 3];
        assert_eq!(
            build(X86Abi::Thiscall, &values, &[1]),
            build_flags(X86Abi::Thiscall, &values, &[false, true, false])
        );
        // A short flag list treats the missing arguments as 32-bit.
        assert_eq!(
            build_flags(X86Abi::Stdcall, &[1, 2], &[]),
            build(X86Abi::Stdcall, &[1, 2], &[])
        );
    }

    #[test]
    fn wide_indices_are_validated() {
        assert_eq!(build(X86Abi::Cdecl, &[1], &[1]), Err(X86Error::Index(1)));
        assert_eq!(
            build(X86Abi::Cdecl, &[1, 2], &[0, 0]),
            Err(X86Error::Duplicate(0))
        );
    }
}
