//! 32-bit Windows argument layout: 64-bit and floating-point stack arguments.
//!
//! The x86 Microsoft ABI passes 64-bit integer arguments as two 32-bit stack
//! slots, low-order first. Microsoft documents that the x86 compiler does not
//! automatically 8-byte-align types larger than four bytes on the stack, so the
//! slots follow each other without padding. A `float` takes one stack slot and
//! a `double` two, low-order first; floating-point arguments are never passed
//! in registers. Register arguments (`this` in `ECX`, or the first two integer
//! `fastcall` arguments) are 32-bit integers; a wide register argument is
//! rejected.

use crate::error::SysError;
use crate::types::{Class, Classes, f32_too_wide};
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
    /// First two integer arguments in `ECX`/`EDX`; the remainder on the
    /// stack.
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
    /// A register argument (`this` or a `fastcall` argument) is 64-bit.
    WideRegister,
    /// The `thiscall` `this` argument is declared floating-point.
    FloatRegister,
    /// A non-wide integer argument does not fit in 32 bits.
    NarrowValue(usize),
    /// An `f32` argument does not fit in 32 bits.
    NarrowFloat(usize),
    /// More arguments than [`MAX_ARGUMENTS`]; the value is the first index
    /// past the limit.
    Count(usize),
}

impl From<X86Error> for SysError {
    fn from(error: X86Error) -> Self {
        match error {
            X86Error::NarrowValue(index) => Self::InvalidArgument {
                index,
                reason: "the value does not fit in a 32-bit argument slot",
            },
            X86Error::NarrowFloat(index) => Self::InvalidArgument {
                index,
                reason: f32_too_wide(index).reason,
            },
            X86Error::FloatRegister => Self::Unsupported {
                operation: "remote call",
                reason: "the thiscall `this` argument must be an integer or a pointer",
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

/// Builds the register and stack placement for `abi` from resolved argument
/// classes ([`Classes::resolve`]).
///
/// `thiscall` passes argument 0 in `ECX`. `fastcall` passes the first two
/// integer arguments in `ECX` and `EDX`, skipping floating-point ones, as
/// MSVC, Clang and rustc do. Everything else goes on the stack in argument
/// order.
pub(crate) fn build_classes(
    abi: X86Abi,
    values: &[u64],
    classes: &Classes,
) -> Result<X86Layout, X86Error> {
    if values.len() > MAX_ARGUMENTS {
        return Err(X86Error::Count(MAX_ARGUMENTS));
    }
    let mut layout = X86Layout {
        ecx: None,
        edx: None,
        slots: [0; MAX_STACK_SLOTS],
        len: 0,
    };
    let mut in_register = [false; MAX_ARGUMENTS];
    match abi {
        X86Abi::Cdecl | X86Abi::Stdcall => {}
        X86Abi::Thiscall => {
            if let Some(this) = values.first() {
                layout.ecx = Some(register(*this, classes.class(0), 0)?);
                in_register[0] = true;
            }
        }
        X86Abi::Fastcall => {
            let candidates = values
                .iter()
                .enumerate()
                .filter(|(index, _)| !classes.class(*index).is_float())
                .take(2);
            for (position, (index, value)) in candidates.enumerate() {
                let value = Some(register(*value, classes.class(index), index)?);
                if position == 0 {
                    layout.ecx = value;
                } else {
                    layout.edx = value;
                }
                in_register[index] = true;
            }
        }
    }
    for (index, value) in values.iter().enumerate() {
        if in_register[index] {
            continue;
        }
        match classes.class(index) {
            Class::Integer => {
                layout.push(u32::try_from(*value).map_err(|_| X86Error::NarrowValue(index))?)?;
            }
            Class::F32 => {
                layout.push(u32::try_from(*value).map_err(|_| X86Error::NarrowFloat(index))?)?;
            }
            Class::Wide | Class::F64 => {
                layout.push(*value as u32)?;
                layout.push((*value >> 32) as u32)?;
            }
        }
    }
    Ok(layout)
}

/// Returns a 32-bit register value or reports why the argument cannot be one.
fn register(value: u64, class: Class, index: usize) -> Result<u32, X86Error> {
    match class {
        Class::Integer => u32::try_from(value).map_err(|_| X86Error::NarrowValue(index)),
        Class::Wide => Err(X86Error::WideRegister),
        Class::F32 | Class::F64 => Err(X86Error::FloatRegister),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Float, Signature};

    /// Resolves `signature`, which must be valid, and lays out `values`.
    fn build(
        abi: X86Abi,
        values: &[u64],
        signature: &Signature<'_>,
    ) -> Result<X86Layout, X86Error> {
        let classes = Classes::resolve(values.len().min(MAX_ARGUMENTS), signature)
            .expect("valid declarations");
        build_classes(abi, values, &classes)
    }

    /// Lays out `values` with the `wide` arguments declared 64-bit.
    fn wide(abi: X86Abi, values: &[u64], wide: &[usize]) -> Result<X86Layout, X86Error> {
        build(
            abi,
            values,
            &Signature {
                wide_arguments: wide,
                ..Signature::default()
            },
        )
    }

    /// Lays out `values` with the `floats` declared.
    fn floats(
        abi: X86Abi,
        values: &[u64],
        floats: &[(usize, Float)],
    ) -> Result<X86Layout, X86Error> {
        build(
            abi,
            values,
            &Signature {
                float_arguments: floats,
                ..Signature::default()
            },
        )
    }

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
            SysError::from(X86Error::NarrowFloat(2)),
            SysError::InvalidArgument { index: 2, .. }
        ));
        assert!(matches!(
            SysError::from(X86Error::FloatRegister),
            SysError::Unsupported { .. }
        ));
        assert!(matches!(
            SysError::from(X86Error::WideRegister),
            SysError::Unsupported { .. }
        ));
    }

    #[test]
    fn cdecl_places_narrow_arguments_in_order() {
        let layout = wide(X86Abi::Cdecl, &[1, 2, 3], &[]).expect("layout");
        assert_eq!(layout.ecx, None);
        assert_eq!(layout.edx, None);
        assert_eq!(layout.stack(), [1, 2, 3]);
    }

    #[test]
    fn cdecl_places_wide_arguments_low_then_high() {
        let layout = wide(X86Abi::Cdecl, &[0x1122_3344_5566_7788, 0x99], &[0]).expect("layout");
        assert_eq!(layout.stack(), [0x5566_7788, 0x1122_3344, 0x99]);
    }

    #[test]
    fn thiscall_takes_this_from_ecx() {
        let layout = wide(X86Abi::Thiscall, &[0xAA, 1, 2], &[]).expect("layout");
        assert_eq!(layout.ecx, Some(0xAA));
        assert_eq!(layout.edx, None);
        assert_eq!(layout.stack(), [1, 2]);
    }

    #[test]
    fn thiscall_wide_fields_follow_this() {
        // CSimpleTop::SendMovementUpdate-like: this, uint64 transport, uint8 seat.
        let layout =
            wide(X86Abi::Thiscall, &[0x1000, 0x0000_0002_0000_0003, 7], &[1]).expect("layout");
        assert_eq!(layout.ecx, Some(0x1000));
        assert_eq!(layout.stack(), [3, 2, 7]);
    }

    #[test]
    fn fastcall_uses_both_register_arguments() {
        let layout = wide(X86Abi::Fastcall, &[0x11, 0x22, 3, 4], &[]).expect("layout");
        assert_eq!(layout.ecx, Some(0x11));
        assert_eq!(layout.edx, Some(0x22));
        assert_eq!(layout.stack(), [3, 4]);
    }

    #[test]
    fn wide_register_arguments_are_rejected() {
        assert_eq!(
            wide(X86Abi::Thiscall, &[1, 2], &[0]),
            Err(X86Error::WideRegister)
        );
        assert_eq!(
            wide(X86Abi::Fastcall, &[1, 2], &[1]),
            Err(X86Error::WideRegister)
        );
    }

    #[test]
    fn narrow_values_must_fit() {
        assert_eq!(
            wide(X86Abi::Cdecl, &[u64::from(u32::MAX) + 1], &[]),
            Err(X86Error::NarrowValue(0))
        );
        assert_eq!(
            wide(X86Abi::Cdecl, &[0x1_0000_0005], &[0]).map(|l| l.stack().to_vec()),
            Ok(vec![5, 1])
        );
    }

    #[test]
    fn six_wide_arguments_fill_every_slot_and_seven_are_refused() {
        let values = [u64::MAX; MAX_ARGUMENTS];
        let indices: Vec<usize> = (0..MAX_ARGUMENTS).collect();
        let layout = wide(X86Abi::Cdecl, &values, &indices).expect("layout");
        assert_eq!(layout.stack().len(), MAX_STACK_SLOTS);
        assert_eq!(
            wide(X86Abi::Cdecl, &[0; MAX_ARGUMENTS + 1], &[]),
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
    fn floating_point_arguments_take_one_or_two_stack_slots() {
        let one = u64::from(1.5f32.to_bits());
        let two = 2.25f64.to_bits();
        let layout = floats(
            X86Abi::Cdecl,
            &[one, 7, two],
            &[(0, Float::F32), (2, Float::F64)],
        )
        .expect("layout");
        assert_eq!(
            layout.stack(),
            [one as u32, 7, two as u32, (two >> 32) as u32]
        );
        assert_eq!(
            floats(X86Abi::Cdecl, &[1 << 32], &[(0, Float::F32)]),
            Err(X86Error::NarrowFloat(0))
        );
    }

    #[test]
    fn fastcall_registers_skip_floating_point_arguments() {
        // f(float a, int b, double c, int d, int e): ECX = b, EDX = d.
        let a = u64::from(0.5f32.to_bits());
        let c = (-3.0f64).to_bits();
        let layout = floats(
            X86Abi::Fastcall,
            &[a, 0x11, c, 0x22, 0x33],
            &[(0, Float::F32), (2, Float::F64)],
        )
        .expect("layout");
        assert_eq!(layout.ecx, Some(0x11));
        assert_eq!(layout.edx, Some(0x22));
        assert_eq!(layout.stack(), [a as u32, c as u32, (c >> 32) as u32, 0x33]);
        // Only floating-point arguments: no register is used.
        let layout = floats(X86Abi::Fastcall, &[a], &[(0, Float::F32)]).expect("layout");
        assert_eq!((layout.ecx, layout.edx), (None, None));
        assert_eq!(layout.stack(), [a as u32]);
    }

    #[test]
    fn thiscall_this_cannot_be_floating_point() {
        assert_eq!(
            floats(X86Abi::Thiscall, &[1, 2], &[(0, Float::F32)]),
            Err(X86Error::FloatRegister)
        );
        let layout = floats(X86Abi::Thiscall, &[0xAA, 2], &[(1, Float::F32)]).expect("layout");
        assert_eq!(layout.ecx, Some(0xAA));
        assert_eq!(layout.stack(), [2]);
    }
}
