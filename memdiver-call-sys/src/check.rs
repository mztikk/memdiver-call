//! Checking a call's declarations before anything is attached.

use crate::error::SysError;
#[cfg(any(target_arch = "x86", target_os = "linux"))]
use crate::types::struct_bytes;
use crate::types::{Classes, Prototype, Signature};
#[cfg(any(target_arch = "x86", target_os = "linux"))]
use crate::x86_args::{self, X86Abi};
use crate::{Abi, MAX_ARGUMENTS};

/// The argument-passing convention of a call's target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Convention {
    /// 32-bit `x86`: native Windows `x86` or a 32-bit Windows PE under Wine.
    X86,
    /// Microsoft x64: native Windows `x86_64` or a 64-bit Windows PE under
    /// Wine.
    MicrosoftX64,
    /// SysV AMD64: native Linux `x86_64`.
    SysV,
}

/// Checks a call's arguments and declarations against `convention` without
/// touching any process.
///
/// It refuses what a call with the same request would refuse before running
/// anything: more than [`MAX_ARGUMENTS`] arguments; declaration indices out
/// of range, repeated or declared two ways; a convention other than
/// [`Abi::Auto`] or a 64-bit declaration on a 64-bit convention; a float and
/// a struct return declared together; an `f32` slot wider than 32 bits or an
/// `f32` passed to a variadic function; a struct argument whose slot is not
/// 0; and on `x86` what [`Convention::X86`] cannot place, as the `x86`
/// backends document. It does not check the struct result buffer, which
/// the call takes separately.
///
/// # Errors
///
/// Returns [`SysError::InvalidArgument`] or [`SysError::Unsupported`] with
/// the reason the call would give.
pub fn check_prototype(
    convention: Convention,
    args: &[u64],
    abi: Abi,
    signature: &Signature<'_>,
    prototype: &Prototype<'_>,
) -> Result<(), SysError> {
    if args.len() > MAX_ARGUMENTS {
        return Err(SysError::InvalidArgument {
            index: MAX_ARGUMENTS,
            reason: "at most six arguments are supported",
        });
    }
    if convention != Convention::X86 {
        if abi != Abi::Auto {
            return Err(SysError::Unsupported {
                operation: "remote call",
                reason: "only the platform default ABI is supported on x86_64",
            });
        }
        if !signature.wide_arguments.is_empty() {
            return Err(SysError::Unsupported {
                operation: "remote call",
                reason: "64-bit argument specifications only apply to 32-bit x86 targets",
            });
        }
    }
    let classes = Classes::resolve_prototype(args.len(), signature, prototype)?;
    classes.check_f32(args)?;
    classes.check_struct_slots(args)?;
    if convention == Convention::X86 {
        #[cfg(any(target_arch = "x86", target_os = "linux"))]
        x86_args::build(
            X86Abi::from(abi),
            args,
            &classes,
            &struct_bytes(prototype.struct_arguments()),
        )?;
        #[cfg(not(any(target_arch = "x86", target_os = "linux")))]
        return Err(SysError::Unsupported {
            operation: "remote call",
            reason: "this host does not call 32-bit x86 targets",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Float;
    use crate::structs::{Scalar, StructLayout, StructValue};

    fn pair() -> StructValue {
        let layout =
            StructLayout::new(8, 4, &[(0, Scalar::I32), (4, Scalar::I32)]).expect("layout");
        StructValue::new(layout, &[1, 0, 0, 0, 2, 0, 0, 0]).expect("value")
    }

    /// The conventions this host checks: a Windows `x86_64` host has no
    /// 32-bit target.
    fn conventions() -> Vec<Convention> {
        let mut conventions = vec![Convention::MicrosoftX64, Convention::SysV];
        if cfg!(any(target_arch = "x86", target_os = "linux")) {
            conventions.push(Convention::X86);
        }
        conventions
    }

    #[test]
    fn plain_calls_pass_on_every_convention() {
        for convention in conventions() {
            check_prototype(
                convention,
                &[1, 2, 3],
                Abi::Auto,
                &Signature::default(),
                &Prototype::new(),
            )
            .expect("plain");
        }
    }

    #[test]
    fn struct_and_variadic_declarations_are_checked() {
        let structs = [(1, pair())];
        let prototype = Prototype::new().with_struct_arguments(&structs);
        for convention in conventions() {
            check_prototype(
                convention,
                &[7, 0],
                Abi::Auto,
                &Signature::default(),
                &prototype,
            )
            .expect("struct");
            assert!(matches!(
                check_prototype(
                    convention,
                    &[7, 5],
                    Abi::Auto,
                    &Signature::default(),
                    &prototype
                ),
                Err(SysError::InvalidArgument { index: 1, .. })
            ));
            assert!(matches!(
                check_prototype(
                    convention,
                    &[7],
                    Abi::Auto,
                    &Signature::default(),
                    &prototype
                ),
                Err(SysError::InvalidArgument { index: 1, .. })
            ));
        }
        let floats = [(2, Float::F32)];
        let signature = Signature {
            float_arguments: &floats,
            ..Signature::default()
        };
        let variadic = Prototype::new().with_variadic(1);
        assert!(matches!(
            check_prototype(
                Convention::SysV,
                &[1, 2, 3],
                Abi::Auto,
                &signature,
                &variadic
            ),
            Err(SysError::InvalidArgument { index: 2, .. })
        ));
        assert!(matches!(
            check_prototype(
                Convention::SysV,
                &[1],
                Abi::Auto,
                &Signature::default(),
                &Prototype::new().with_variadic(2)
            ),
            Err(SysError::InvalidArgument { index: 2, .. })
        ));
    }

    #[cfg(any(target_arch = "x86", target_os = "linux"))]
    #[test]
    fn x86_refuses_what_the_compilers_place_differently() {
        let structs = [(1, pair())];
        let with_struct = Prototype::new().with_struct_arguments(&structs);
        assert!(matches!(
            check_prototype(
                Convention::X86,
                &[1, 0],
                Abi::Fastcall,
                &Signature::default(),
                &with_struct
            ),
            Err(SysError::Unsupported { .. })
        ));
        assert!(matches!(
            check_prototype(
                Convention::X86,
                &[1, 2],
                Abi::Stdcall,
                &Signature::default(),
                &Prototype::new().with_variadic(1)
            ),
            Err(SysError::Unsupported { .. })
        ));
    }

    #[test]
    fn the_64_bit_conventions_take_only_the_default_abi() {
        assert!(matches!(
            check_prototype(
                Convention::MicrosoftX64,
                &[1],
                Abi::Stdcall,
                &Signature::default(),
                &Prototype::new()
            ),
            Err(SysError::Unsupported { .. })
        ));
        let wide = [0];
        assert!(matches!(
            check_prototype(
                Convention::SysV,
                &[1],
                Abi::Auto,
                &Signature {
                    wide_arguments: &wide,
                    ..Signature::default()
                },
                &Prototype::new()
            ),
            Err(SysError::Unsupported { .. })
        ));
    }
}
