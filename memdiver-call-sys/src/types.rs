//! Declared argument and return types beyond plain integers.
//!
//! Every argument travels in a `u64` slot. Without a declaration it is an
//! integer or a pointer, and the result is the integer return register(s).
//! A [`Signature`] declares the exceptions: 64-bit integers on `x86`,
//! floating-point arguments, and a floating-point return value. The backends
//! resolve it once into per-argument [`Class`]es and place each class where
//! the convention wants it.

use crate::MAX_ARGUMENTS;
use crate::error::SysError;

/// A floating-point type, of an argument or of the return value.
///
/// The value travels as its IEEE 754 bits in the `u64` slot: an `f32` in the
/// low 32 bits (`u64::from(x.to_bits())`, read back with
/// `f32::from_bits(result as u32)`), an `f64` in all 64
/// (`x.to_bits()`, read back with `f64::from_bits(result)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Float {
    /// `float`, IEEE 754 binary32.
    F32,
    /// `double`, IEEE 754 binary64.
    F64,
}

/// The declared types of one call.
///
/// Arguments that are not listed are integers or pointers; without a
/// floating-point return the result is `RAX` or `EDX:EAX`. An index may be
/// listed once across both lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Signature<'a> {
    /// Indices of 64-bit integer arguments; `x86` targets only.
    pub wide_arguments: &'a [usize],
    /// Indices and types of floating-point arguments.
    pub float_arguments: &'a [(usize, Float)],
    /// The floating-point type the function returns, if it returns one.
    pub float_return: Option<Float>,
}

/// What one argument slot holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) enum Class {
    /// An integer or a pointer: 32-bit on `x86`, 64-bit on `x86_64`.
    #[default]
    Integer,
    /// A 64-bit integer on `x86`: two stack slots, low word first.
    Wide,
    /// A `float`.
    F32,
    /// A `double`.
    F64,
}

impl Class {
    /// Returns `true` for a floating-point argument.
    pub(crate) fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
}

/// A declaration that names an unusable argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InvalidDeclaration {
    /// The argument index.
    pub(crate) index: usize,
    /// Why it was rejected.
    pub(crate) reason: &'static str,
}

impl From<InvalidDeclaration> for SysError {
    fn from(error: InvalidDeclaration) -> Self {
        Self::InvalidArgument {
            index: error.index,
            reason: error.reason,
        }
    }
}

/// A [`Signature`] resolved for a known argument count, without allocating.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Classes {
    arguments: [Class; MAX_ARGUMENTS],
    result: Option<Float>,
}

impl Classes {
    /// Resolves `signature` for `count` arguments.
    ///
    /// The wide list is checked first, with the messages the 32-bit backends
    /// have always used, then the floating-point list.
    pub(crate) fn resolve(
        count: usize,
        signature: &Signature<'_>,
    ) -> Result<Self, InvalidDeclaration> {
        Self::default()
            .with_wide(count, signature.wide_arguments)?
            .with_floats(count, signature.float_arguments)
            .map(|classes| classes.with_result(signature.float_return))
    }

    /// Replaces the 64-bit declarations of a call with `count` arguments,
    /// keeping the floating-point ones.
    pub(crate) fn with_wide(
        mut self,
        count: usize,
        indices: &[usize],
    ) -> Result<Self, InvalidDeclaration> {
        for class in &mut self.arguments {
            if *class == Class::Wide {
                *class = Class::Integer;
            }
        }
        let declared = count.min(MAX_ARGUMENTS);
        for &index in indices {
            let slot = self
                .arguments
                .get_mut(..declared)
                .and_then(|slots| slots.get_mut(index))
                .ok_or(InvalidDeclaration {
                    index,
                    reason: "the wide-argument index is out of range",
                })?;
            match *slot {
                Class::Integer => {}
                Class::Wide => {
                    return Err(InvalidDeclaration {
                        index,
                        reason: "the wide-argument index is repeated",
                    });
                }
                Class::F32 | Class::F64 => return Err(both(index)),
            }
            *slot = Class::Wide;
        }
        Ok(self)
    }

    /// Replaces the floating-point declarations of a call with `count`
    /// arguments, keeping the 64-bit ones.
    pub(crate) fn with_floats(
        mut self,
        count: usize,
        floats: &[(usize, Float)],
    ) -> Result<Self, InvalidDeclaration> {
        for class in &mut self.arguments {
            if class.is_float() {
                *class = Class::Integer;
            }
        }
        let declared = count.min(MAX_ARGUMENTS);
        for &(index, float) in floats {
            let slot = self
                .arguments
                .get_mut(..declared)
                .and_then(|slots| slots.get_mut(index))
                .ok_or(InvalidDeclaration {
                    index,
                    reason: "the floating-point argument index is out of range",
                })?;
            match *slot {
                Class::Integer => {}
                Class::Wide => return Err(both(index)),
                Class::F32 | Class::F64 => {
                    return Err(InvalidDeclaration {
                        index,
                        reason: "the floating-point argument index is repeated",
                    });
                }
            }
            *slot = match float {
                Float::F32 => Class::F32,
                Float::F64 => Class::F64,
            };
        }
        Ok(self)
    }

    /// Replaces the declared return type.
    pub(crate) fn with_result(self, result: Option<Float>) -> Self {
        Self { result, ..self }
    }

    /// Returns the class of argument `index`.
    pub(crate) fn class(&self, index: usize) -> Class {
        self.arguments.get(index).copied().unwrap_or_default()
    }

    /// Returns the declared floating-point return type.
    pub(crate) fn result(&self) -> Option<Float> {
        self.result
    }

    /// Returns `true` when any of the first `count` arguments is
    /// floating-point.
    #[cfg(any(target_os = "linux", target_arch = "x86_64", test))]
    pub(crate) fn has_float(&self, count: usize) -> bool {
        self.arguments
            .iter()
            .take(count)
            .any(|class| class.is_float())
    }

    /// Refuses an `f32` argument whose value does not fit in 32 bits.
    pub(crate) fn check_f32(&self, values: &[u64]) -> Result<(), InvalidDeclaration> {
        for (index, value) in values.iter().enumerate() {
            if self.class(index) == Class::F32 && *value > u64::from(u32::MAX) {
                return Err(f32_too_wide(index));
            }
        }
        Ok(())
    }

    /// Splits the arguments the SysV AMD64 way: integers into the integer
    /// registers in order, floating-point values into `XMM0` and on in
    /// order. With at most six arguments nothing goes on the stack.
    ///
    /// The caller has run [`Classes::check_f32`].
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn sysv(&self, values: &[u64]) -> SysV {
        let mut split = SysV::default();
        for (index, value) in values.iter().take(MAX_ARGUMENTS).enumerate() {
            if self.class(index).is_float() {
                if let Some(slot) = split.xmm.get_mut(split.vectors) {
                    *slot = *value;
                }
                split.vectors += 1;
            } else {
                if let Some(slot) = split.integers.get_mut(split.registers) {
                    *slot = *value;
                }
                split.registers += 1;
            }
        }
        split
    }

    /// Masks a raw 64-bit result to the declared return type: an `f32` read
    /// from `XMM0` keeps only its low 32 bits.
    pub(crate) fn mask_result(&self, raw: u64) -> u64 {
        match self.result {
            Some(Float::F32) => raw & u64::from(u32::MAX),
            _ => raw,
        }
    }
}

/// The refusal of an argument declared both 64-bit and floating-point.
fn both(index: usize) -> InvalidDeclaration {
    InvalidDeclaration {
        index,
        reason: "the argument is declared both 64-bit and floating-point",
    }
}

/// The refusal of an `f32` value wider than 32 bits.
pub(crate) fn f32_too_wide(index: usize) -> InvalidDeclaration {
    InvalidDeclaration {
        index,
        reason: "an f32 argument carries its bits in the low 32 bits of its slot",
    }
}

/// The SysV AMD64 register assignment of one call.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SysV {
    /// `RDI`, `RSI`, `RDX`, `RCX`, `R8`, `R9`, in that order.
    pub(crate) integers: [u64; MAX_ARGUMENTS],
    /// `XMM0` to `XMM5`, low 64 bits.
    pub(crate) xmm: [u64; MAX_ARGUMENTS],
    /// How many integer registers carry arguments.
    pub(crate) registers: usize,
    /// How many vector registers carry arguments; `AL` for a variadic callee.
    pub(crate) vectors: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(count: usize, signature: Signature<'_>) -> Result<Classes, InvalidDeclaration> {
        Classes::resolve(count, &signature)
    }

    #[test]
    fn undeclared_arguments_are_integers() {
        let classes = resolve(3, Signature::default()).expect("resolve");
        assert_eq!(classes.class(0), Class::Integer);
        assert_eq!(classes.class(5), Class::Integer);
        assert_eq!(classes.result(), None);
        assert!(!classes.has_float(6));
    }

    #[test]
    fn declarations_set_their_classes() {
        let classes = resolve(
            4,
            Signature {
                wide_arguments: &[1],
                float_arguments: &[(0, Float::F64), (3, Float::F32)],
                float_return: Some(Float::F32),
            },
        )
        .expect("resolve");
        assert_eq!(classes.class(0), Class::F64);
        assert_eq!(classes.class(1), Class::Wide);
        assert_eq!(classes.class(2), Class::Integer);
        assert_eq!(classes.class(3), Class::F32);
        assert_eq!(classes.result(), Some(Float::F32));
        assert!(classes.has_float(1));
        assert!(!classes.has_float(0));
    }

    #[test]
    fn bad_declarations_name_the_argument() {
        let refused = |signature| resolve(2, signature).expect_err("refused");
        assert_eq!(
            refused(Signature {
                wide_arguments: &[2],
                ..Signature::default()
            }),
            InvalidDeclaration {
                index: 2,
                reason: "the wide-argument index is out of range"
            }
        );
        assert_eq!(
            refused(Signature {
                wide_arguments: &[1, 1],
                ..Signature::default()
            })
            .reason,
            "the wide-argument index is repeated"
        );
        assert_eq!(
            refused(Signature {
                float_arguments: &[(2, Float::F32)],
                ..Signature::default()
            })
            .index,
            2
        );
        assert_eq!(
            refused(Signature {
                float_arguments: &[(0, Float::F32), (0, Float::F64)],
                ..Signature::default()
            })
            .reason,
            "the floating-point argument index is repeated"
        );
        assert_eq!(
            refused(Signature {
                wide_arguments: &[1],
                float_arguments: &[(1, Float::F64)],
                float_return: None,
            })
            .reason,
            "the argument is declared both 64-bit and floating-point"
        );
    }

    #[test]
    fn each_list_replaces_only_its_own_declarations() {
        let classes = Classes::default()
            .with_wide(3, &[2])
            .and_then(|classes| classes.with_floats(3, &[(0, Float::F32)]))
            .expect("declared");
        let replaced = classes
            .with_floats(3, &[(1, Float::F64)])
            .expect("replaced");
        assert_eq!(
            [0, 1, 2].map(|index| replaced.class(index)),
            [Class::Integer, Class::F64, Class::Wide]
        );
        let cleared = replaced.with_wide(3, &[]).expect("cleared");
        assert_eq!(cleared.class(2), Class::Integer);
        assert_eq!(cleared.class(1), Class::F64);
        // A new wide declaration still sees the floating-point one.
        assert_eq!(cleared.with_wide(3, &[1]), Err(both(1)));
        assert_eq!(
            cleared.with_result(Some(Float::F64)).result(),
            Some(Float::F64)
        );
    }

    #[test]
    fn an_f32_value_must_fit_in_32_bits() {
        let classes = resolve(
            2,
            Signature {
                float_arguments: &[(1, Float::F32)],
                ..Signature::default()
            },
        )
        .expect("resolve");
        assert!(classes.check_f32(&[u64::MAX, u64::from(u32::MAX)]).is_ok());
        assert_eq!(classes.check_f32(&[0, 1 << 32]), Err(f32_too_wide(1)));
    }

    #[test]
    fn sysv_splits_integers_and_floats_in_their_own_order() {
        let classes = resolve(
            6,
            Signature {
                float_arguments: &[(0, Float::F64), (2, Float::F32), (5, Float::F64)],
                ..Signature::default()
            },
        )
        .expect("resolve");
        let split = classes.sysv(&[10, 11, 12, 13, 14, 15]);
        assert_eq!(split.xmm[..3], [10, 12, 15]);
        assert_eq!(split.integers[..3], [11, 13, 14]);
        assert_eq!((split.registers, split.vectors), (3, 3));
    }

    #[test]
    fn an_f32_result_keeps_only_its_low_bits() {
        let f32_result = resolve(
            0,
            Signature {
                float_return: Some(Float::F32),
                ..Signature::default()
            },
        )
        .expect("resolve");
        assert_eq!(f32_result.mask_result(0xDEAD_BEEF_3F80_0000), 0x3F80_0000);
        let integer = resolve(0, Signature::default()).expect("resolve");
        assert_eq!(integer.mask_result(u64::MAX), u64::MAX);
    }
}
