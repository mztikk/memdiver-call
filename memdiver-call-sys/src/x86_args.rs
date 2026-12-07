//! 32-bit Windows argument layout: 64-bit, floating-point and struct stack
//! arguments.
//!
//! The x86 Microsoft ABI passes 64-bit integer arguments as two 32-bit stack
//! slots, low-order first. Microsoft documents that the x86 compiler does not
//! automatically 8-byte-align types larger than four bytes on the stack, so the
//! slots follow each other without padding. A `float` takes one stack slot and
//! a `double` two, low-order first; floating-point arguments are never passed
//! in registers. A struct argument is copied onto the stack, padded to a
//! multiple of four bytes. Register arguments (`this` in `ECX`, or the first
//! two integer `fastcall` arguments) are 32-bit integers; a wide register
//! argument is rejected.
//!
//! A struct of 1, 2, 4 or 8 bytes is returned in `EDX:EAX`; any other is
//! written through a hidden pointer, the first stack argument, which the
//! callee also returns in `EAX`. MSVC and the MinGW compilers (GCC and Clang)
//! agree on that for `cdecl` and `stdcall`, and disagree elsewhere, so the
//! layout refuses what they place differently: a struct argument to a
//! `fastcall` function (MinGW gives it a register position, MSVC does not), a
//! struct returned by a `thiscall` or `fastcall` function (they put the
//! hidden pointer in different places), and a struct holding a single
//! `float` or `double` (MSVC returns it in `EAX`/`EDX:EAX`, MinGW in `ST0`).

use crate::error::SysError;
use crate::structs::{MAX_STRUCT_SIZE, Shape, word32};
#[cfg(test)]
use crate::types::NO_STRUCTS;
use crate::types::{Class, Classes, StructBytes, f32_too_wide};
use crate::{Abi, MAX_ARGUMENTS};

/// The most stack slots a call can use: the hidden return pointer, then
/// every argument a largest struct.
pub(crate) const MAX_STACK_SLOTS: usize = 1 + MAX_ARGUMENTS * (MAX_STRUCT_SIZE / 4);

/// The largest alignment of an `x86` struct argument: the stack slots are
/// four-byte aligned, and a `double` member makes eight.
const MAX_STRUCT_ALIGN: usize = 8;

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
    /// The first stack slot is the hidden pointer to the struct return
    /// buffer, set with [`X86Layout::set_hidden`].
    pub(crate) hidden: bool,
    slots: [u32; MAX_STACK_SLOTS],
    len: usize,
}

impl X86Layout {
    /// Dwords written at `[ESP]`, `[ESP+4]`, ... before the `call`; the callee
    /// sees them at `[ESP+4]` and later.
    pub(crate) fn stack(&self) -> &[u32] {
        self.slots.get(..self.len).unwrap_or(&[])
    }

    /// Points the hidden first stack slot at the struct return buffer when
    /// the call has one.
    pub(crate) fn set_hidden(&mut self, address: u32) {
        if self.hidden
            && let Some(slot) = self.slots.first_mut()
        {
            *slot = address;
        }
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
        self.ecx == other.ecx
            && self.edx == other.edx
            && self.hidden == other.hidden
            && self.stack() == other.stack()
    }
}

impl Eq for X86Layout {}

/// Why a 32-bit argument list cannot be laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum X86Error {
    /// A register argument (`this` or a `fastcall` argument) is 64-bit.
    WideRegister,
    /// The `thiscall` `this` argument is declared floating-point or a
    /// struct.
    ThisNotInteger,
    /// A non-wide integer argument does not fit in 32 bits.
    NarrowValue(usize),
    /// An `f32` argument does not fit in 32 bits.
    NarrowFloat(usize),
    /// More arguments than [`MAX_ARGUMENTS`]; the value is the first index
    /// past the limit.
    Count(usize),
    /// A struct argument to a `fastcall` function.
    FastcallStruct,
    /// A struct argument aligned to more than eight bytes.
    StructAlign(usize),
    /// A struct returned by a `thiscall` or `fastcall` function.
    RegisterConventionReturn,
    /// A returned struct that holds a single `float` or `double`.
    SingleFloatReturn,
    /// A variadic function with a convention other than `cdecl`.
    Variadic,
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
            X86Error::Count(index) => Self::InvalidArgument {
                index,
                reason: "at most six arguments are supported",
            },
            X86Error::StructAlign(index) => Self::InvalidArgument {
                index,
                reason: STRUCT_ALIGN,
            },
            other => Self::Unsupported {
                operation: "remote call",
                reason: other.unsupported_reason(),
            },
        }
    }
}

/// Why an `x86` struct argument is refused for its alignment.
pub(crate) const STRUCT_ALIGN: &str = "an x86 struct argument is aligned to at most 8 bytes";

impl X86Error {
    /// The reason of an error that is a refused convention or declaration
    /// rather than a bad argument value.
    pub(crate) fn unsupported_reason(self) -> &'static str {
        match self {
            Self::WideRegister => {
                "64-bit register arguments are not supported; only stack arguments may be wide"
            }
            Self::ThisNotInteger => "the thiscall `this` argument must be an integer or a pointer",
            Self::FastcallStruct => {
                "a struct argument to a fastcall function is placed differently by MSVC and by MinGW"
            }
            Self::RegisterConventionReturn => {
                "a struct returned by a thiscall or fastcall function is placed differently by MSVC and by MinGW"
            }
            Self::SingleFloatReturn => {
                "a struct holding a single float or double is returned in EAX/EDX:EAX by MSVC and in ST0 by MinGW; declare an integer or a floating-point return instead"
            }
            Self::Variadic => "a variadic function uses the cdecl convention on x86",
            Self::NarrowValue(_) | Self::NarrowFloat(_) | Self::Count(_) | Self::StructAlign(_) => {
                "the argument cannot be passed"
            }
        }
    }
}

/// Builds the register and stack placement for `abi` from resolved argument
/// classes ([`Classes::resolve`]) without struct arguments.
#[cfg(test)]
pub(crate) fn build_classes(
    abi: X86Abi,
    values: &[u64],
    classes: &Classes,
) -> Result<X86Layout, X86Error> {
    build(abi, values, classes, &NO_STRUCTS)
}

/// Builds the register and stack placement for `abi` from resolved argument
/// classes ([`Classes::resolve_prototype`]); `structs` holds the bytes of
/// every struct argument.
///
/// `thiscall` passes argument 0 in `ECX`. `fastcall` passes the first two
/// integer arguments in `ECX` and `EDX`, skipping floating-point ones, as
/// MSVC, Clang and rustc do. Everything else goes on the stack in argument
/// order, after the hidden pointer of a struct returned in memory.
pub(crate) fn build(
    abi: X86Abi,
    values: &[u64],
    classes: &Classes,
    structs: &StructBytes<'_>,
) -> Result<X86Layout, X86Error> {
    if values.len() > MAX_ARGUMENTS {
        return Err(X86Error::Count(MAX_ARGUMENTS));
    }
    if classes.variadic().is_some() && abi != X86Abi::Cdecl {
        return Err(X86Error::Variadic);
    }
    let mut layout = X86Layout {
        ecx: None,
        edx: None,
        hidden: false,
        slots: [0; MAX_STACK_SLOTS],
        len: 0,
    };
    if let Some(shape) = classes.struct_result() {
        layout.hidden = returns_in_memory(abi, shape)?;
        if layout.hidden {
            layout.push(0)?;
        }
    }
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
            if (0..values.len()).any(|index| classes.class(index).shape().is_some()) {
                return Err(X86Error::FastcallStruct);
            }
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
            Class::Struct(shape) => {
                if shape.align > MAX_STRUCT_ALIGN {
                    return Err(X86Error::StructAlign(index));
                }
                let bytes = structs.get(index).copied().unwrap_or(&[]);
                for word in 0..shape.size.div_ceil(4) {
                    layout.push(word32(bytes, word))?;
                }
            }
        }
    }
    Ok(layout)
}

/// Returns `true` when a struct is returned through a hidden pointer and
/// `false` when it comes back in `EDX:EAX`, or refuses a return the
/// compilers place differently.
fn returns_in_memory(abi: X86Abi, shape: Shape) -> Result<bool, X86Error> {
    if matches!(abi, X86Abi::Thiscall | X86Abi::Fastcall) {
        return Err(X86Error::RegisterConventionReturn);
    }
    if shape.single_float.is_some() {
        return Err(X86Error::SingleFloatReturn);
    }
    Ok(!shape.is_register_sized())
}

/// Returns a 32-bit register value or reports why the argument cannot be one.
fn register(value: u64, class: Class, index: usize) -> Result<u32, X86Error> {
    match class {
        Class::Integer => u32::try_from(value).map_err(|_| X86Error::NarrowValue(index)),
        Class::Wide => Err(X86Error::WideRegister),
        Class::F32 | Class::F64 | Class::Struct(_) => Err(X86Error::ThisNotInteger),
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
            SysError::from(X86Error::ThisNotInteger),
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
        assert_eq!(layout.stack().len(), 2 * MAX_ARGUMENTS);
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
            Err(X86Error::ThisNotInteger)
        );
        let layout = floats(X86Abi::Thiscall, &[0xAA, 2], &[(1, Float::F32)]).expect("layout");
        assert_eq!(layout.ecx, Some(0xAA));
        assert_eq!(layout.stack(), [2]);
    }

    use crate::structs::{Scalar, StructLayout};

    fn shape(size: usize, align: usize, fields: &[(usize, Scalar)]) -> Shape {
        StructLayout::new(size, align, fields)
            .expect("valid layout")
            .shape()
    }

    /// Lays out `values` with `structs` declared and an optional struct
    /// return.
    fn with_structs(
        abi: X86Abi,
        values: &[u64],
        structs: &[(usize, Shape, &[u8])],
        result: Option<Shape>,
    ) -> Result<X86Layout, X86Error> {
        let mut classes = Classes::default()
            .with_structs(
                values.len(),
                structs.iter().map(|(index, shape, _)| (*index, *shape)),
            )
            .expect("declared");
        if let Some(shape) = result {
            classes = classes.with_struct_result(shape);
        }
        let mut bytes = NO_STRUCTS;
        for (index, _, value) in structs {
            bytes[*index] = value;
        }
        super::build(abi, values, &classes, &bytes)
    }

    #[test]
    fn struct_arguments_are_copied_onto_the_stack_padded_to_dwords() {
        // f(int x, struct { char a, b, c; } s, struct { double d; int i; } t, int y)
        let three = shape(3, 1, &[(0, Scalar::I8), (1, Scalar::I8), (2, Scalar::I8)]);
        let sixteen = shape(16, 8, &[(0, Scalar::F64), (8, Scalar::I32)]);
        let t: Vec<u8> = (1..=16).collect();
        let layout = with_structs(
            X86Abi::Cdecl,
            &[7, 0, 0, 9],
            &[(1, three, &[0xA, 0xB, 0xC]), (2, sixteen, &t)],
            None,
        )
        .expect("layout");
        assert_eq!(
            layout.stack(),
            [
                7,
                0x000C_0B0A,
                word32(&t, 0),
                word32(&t, 1),
                word32(&t, 2),
                word32(&t, 3),
                9
            ]
        );
        assert!(!layout.hidden);
        // `stdcall` and `thiscall` arguments after `this` are placed alike.
        let this = with_structs(
            X86Abi::Thiscall,
            &[0xAA, 0],
            &[(1, three, &[1, 2, 3])],
            None,
        )
        .expect("layout");
        assert_eq!(this.ecx, Some(0xAA));
        assert_eq!(this.stack(), [0x0003_0201]);
    }

    #[test]
    fn struct_conventions_the_compilers_disagree_on_are_refused() {
        let pair = shape(8, 4, &[(0, Scalar::I32), (4, Scalar::I32)]);
        let bytes = [0u8; 8];
        assert_eq!(
            with_structs(X86Abi::Fastcall, &[1, 0], &[(1, pair, &bytes)], None),
            Err(X86Error::FastcallStruct)
        );
        assert_eq!(
            with_structs(X86Abi::Thiscall, &[0, 1], &[(0, pair, &bytes)], None),
            Err(X86Error::ThisNotInteger)
        );
        for abi in [X86Abi::Thiscall, X86Abi::Fastcall] {
            assert_eq!(
                with_structs(abi, &[1], &[], Some(pair)),
                Err(X86Error::RegisterConventionReturn)
            );
        }
        let single = shape(8, 8, &[(0, Scalar::F64)]);
        assert_eq!(
            with_structs(X86Abi::Cdecl, &[], &[], Some(single)),
            Err(X86Error::SingleFloatReturn)
        );
        let aligned = shape(16, 16, &[(0, Scalar::I32)]);
        assert_eq!(
            with_structs(X86Abi::Cdecl, &[0], &[(0, aligned, &[0; 16])], None),
            Err(X86Error::StructAlign(0))
        );
        for error in [
            X86Error::FastcallStruct,
            X86Error::RegisterConventionReturn,
            X86Error::SingleFloatReturn,
            X86Error::Variadic,
            X86Error::ThisNotInteger,
        ] {
            assert!(matches!(
                SysError::from(error),
                SysError::Unsupported { .. }
            ));
        }
        assert!(matches!(
            SysError::from(X86Error::StructAlign(3)),
            SysError::InvalidArgument {
                index: 3,
                reason: STRUCT_ALIGN
            }
        ));
    }

    #[test]
    fn struct_returns_use_registers_or_a_hidden_first_slot() {
        let pair = shape(8, 4, &[(0, Scalar::F32), (4, Scalar::F32)]);
        let layout = with_structs(X86Abi::Cdecl, &[1, 2], &[], Some(pair)).expect("layout");
        assert!(!layout.hidden);
        assert_eq!(layout.stack(), [1, 2]);

        let twelve = shape(
            12,
            4,
            &[(0, Scalar::I32), (4, Scalar::I32), (8, Scalar::I32)],
        );
        for abi in [X86Abi::Cdecl, X86Abi::Stdcall] {
            let mut layout = with_structs(abi, &[1, 2], &[], Some(twelve)).expect("layout");
            assert!(layout.hidden);
            assert_eq!(layout.stack(), [0, 1, 2]);
            layout.set_hidden(0x0040_1000);
            assert_eq!(layout.stack(), [0x0040_1000, 1, 2]);
        }
        // Without a hidden pointer the first slot stays the first argument.
        let mut layout = with_structs(X86Abi::Cdecl, &[5], &[], None).expect("layout");
        layout.set_hidden(0x1000);
        assert_eq!(layout.stack(), [5]);
    }

    #[test]
    fn a_variadic_function_must_be_cdecl() {
        let classes = Classes::default().with_variadic(2, 1).expect("variadic");
        assert!(build_classes(X86Abi::Cdecl, &[1, 2], &classes).is_ok());
        for abi in [X86Abi::Stdcall, X86Abi::Thiscall, X86Abi::Fastcall] {
            assert_eq!(
                build_classes(abi, &[1, 2], &classes),
                Err(X86Error::Variadic)
            );
        }
    }

    #[test]
    fn six_largest_structs_and_a_hidden_pointer_fill_the_stack() {
        let largest = shape(MAX_STRUCT_SIZE, 4, &[(0, Scalar::I32)]);
        let bytes = [0x5Au8; MAX_STRUCT_SIZE];
        let structs: Vec<(usize, Shape, &[u8])> = (0..MAX_ARGUMENTS)
            .map(|index| (index, largest, &bytes[..]))
            .collect();
        let layout = with_structs(X86Abi::Cdecl, &[0; MAX_ARGUMENTS], &structs, Some(largest))
            .expect("layout");
        assert_eq!(layout.stack().len(), MAX_STACK_SLOTS);
        assert!(layout.stack()[1..].iter().all(|word| *word == 0x5A5A_5A5A));
    }
}
