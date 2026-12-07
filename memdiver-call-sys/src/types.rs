//! Declared argument and return types beyond plain integers.
//!
//! Every argument travels in a `u64` slot. Without a declaration it is an
//! integer or a pointer, and the result is the integer return register(s).
//! A [`Signature`] declares the scalar exceptions: 64-bit integers on `x86`,
//! floating-point arguments, and a floating-point return value. A
//! [`Prototype`] declares the rest: structs passed and returned by value, and
//! a variadic parameter list. The backends resolve both once into
//! per-argument [`Class`]es and place each class where the convention wants
//! it.

use crate::MAX_ARGUMENTS;
use crate::error::SysError;
#[cfg(any(target_os = "linux", target_arch = "x86", test))]
use crate::structs::MAX_STRUCT_SIZE;
#[cfg(any(target_os = "linux", test))]
use crate::structs::{Eightbyte, word64};
use crate::structs::{Shape, StructLayout, StructValue};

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

/// The parts of a function prototype that [`Signature`] does not declare:
/// structs passed and returned by value, and a variadic parameter list.
///
/// The default declares none of them. Build one with the `with_` methods:
///
/// ```
/// use memdiver_call_sys::{Prototype, Scalar, StructLayout, StructValue};
///
/// let pair = StructLayout::new(8, 4, &[(0, Scalar::I32), (4, Scalar::I32)])?;
/// let arguments = [(1, StructValue::new(pair.clone(), &[0; 8])?)];
/// let prototype = Prototype::new()
///     .with_struct_arguments(&arguments)
///     .with_struct_return(&pair)
///     .with_variadic(2);
/// assert_eq!(prototype.variadic(), Some(2));
/// # Ok::<(), memdiver_call_sys::LayoutError>(())
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Prototype<'a> {
    struct_arguments: &'a [(usize, StructValue)],
    struct_return: Option<&'a StructLayout>,
    fixed: Option<usize>,
}

impl<'a> Prototype<'a> {
    /// A prototype without structs that is not variadic.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            struct_arguments: &[],
            struct_return: None,
            fixed: None,
        }
    }

    /// Declares the arguments that are structs passed by value, with their
    /// values.
    ///
    /// The `u64` slot of a struct argument is a placeholder and must be 0;
    /// the value comes from here. An index may be listed once, and not also
    /// as a 64-bit or floating-point argument.
    #[must_use]
    pub const fn with_struct_arguments(self, structs: &'a [(usize, StructValue)]) -> Self {
        Self {
            struct_arguments: structs,
            ..self
        }
    }

    /// Declares that the function returns a struct by value.
    #[must_use]
    pub const fn with_struct_return(self, layout: &'a StructLayout) -> Self {
        Self {
            struct_return: Some(layout),
            ..self
        }
    }

    /// Declares that the function is variadic, with `fixed` named
    /// parameters before the `...`.
    ///
    /// Arguments from index `fixed` on are the variadic ones. C promotes a
    /// `float` passed through `...` to `double`, so such an argument must be
    /// declared [`Float::F64`].
    #[must_use]
    pub const fn with_variadic(self, fixed: usize) -> Self {
        Self {
            fixed: Some(fixed),
            ..self
        }
    }

    /// Returns the struct arguments.
    #[must_use]
    pub const fn struct_arguments(&self) -> &'a [(usize, StructValue)] {
        self.struct_arguments
    }

    /// Returns the declared struct return type, if any.
    #[must_use]
    pub const fn struct_return(&self) -> Option<&'a StructLayout> {
        self.struct_return
    }

    /// Returns the number of named parameters of a variadic function, or
    /// `None` for a function that is not variadic.
    #[must_use]
    pub const fn variadic(&self) -> Option<usize> {
        self.fixed
    }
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
    /// A struct passed by value.
    Struct(Shape),
}

impl Class {
    /// Returns `true` for a floating-point argument.
    pub(crate) fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }

    /// Returns the shape of a struct argument.
    pub(crate) fn shape(self) -> Option<Shape> {
        match self {
            Self::Struct(shape) => Some(shape),
            _ => None,
        }
    }
}

/// What the function returns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) enum Return {
    /// An integer, a pointer or nothing: the integer return register(s).
    #[default]
    Integer,
    /// A `float` or a `double`.
    Float(Float),
    /// A struct by value.
    Struct(Shape),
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

/// The bytes of each struct argument, by index; empty for the others.
pub(crate) type StructBytes<'a> = [&'a [u8]; MAX_ARGUMENTS];

/// No struct arguments.
pub(crate) const NO_STRUCTS: StructBytes<'static> = [&[]; MAX_ARGUMENTS];

/// Zero bytes, long enough for any struct: the value a declaration is
/// checked with before a call supplies the real one.
#[cfg(target_arch = "x86")]
pub(crate) static ZERO_STRUCT: [u8; MAX_STRUCT_SIZE] = [0; MAX_STRUCT_SIZE];

/// Returns the bytes of each struct argument by index.
///
/// Indices past [`MAX_ARGUMENTS`] are dropped; [`Classes::resolve_prototype`]
/// refuses them.
pub(crate) fn struct_bytes(structs: &[(usize, StructValue)]) -> StructBytes<'_> {
    let mut bytes: StructBytes<'_> = NO_STRUCTS;
    for (index, value) in structs {
        if let Some(slot) = bytes.get_mut(*index) {
            *slot = value.bytes();
        }
    }
    bytes
}

/// A [`Signature`] and a [`Prototype`] resolved for a known argument count,
/// without allocating.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Classes {
    arguments: [Class; MAX_ARGUMENTS],
    result: Return,
    /// The number of named parameters of a variadic function.
    fixed: Option<usize>,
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

    /// Resolves `signature` and `prototype` for `count` arguments: the
    /// scalar declarations as [`Classes::resolve`] does, then the struct
    /// arguments, the return type and the variadic declaration.
    pub(crate) fn resolve_prototype(
        count: usize,
        signature: &Signature<'_>,
        prototype: &Prototype<'_>,
    ) -> Result<Self, SysError> {
        let structs = prototype
            .struct_arguments()
            .iter()
            .map(|(index, value)| (*index, value.layout().shape()));
        let mut classes = Self::resolve(count, signature)?.with_structs(count, structs)?;
        if let Some(layout) = prototype.struct_return() {
            if signature.float_return.is_some() {
                return Err(SysError::Unsupported {
                    operation: "remote call",
                    reason: "a function returns either a floating-point value or a struct, not both",
                });
            }
            classes = classes.with_struct_result(layout.shape());
        }
        if let Some(fixed) = prototype.variadic() {
            classes = classes.with_variadic(count, fixed)?;
        }
        Ok(classes)
    }

    /// Replaces the 64-bit declarations of a call with `count` arguments,
    /// keeping the floating-point and struct ones.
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
                Class::Struct(_) => return Err(wide_struct(index)),
            }
            *slot = Class::Wide;
        }
        Ok(self)
    }

    /// Replaces the floating-point declarations of a call with `count`
    /// arguments, keeping the 64-bit and struct ones.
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
                Class::Struct(_) => return Err(float_struct(index)),
            }
            *slot = match float {
                Float::F32 => Class::F32,
                Float::F64 => Class::F64,
            };
        }
        self.check_variadic()?;
        Ok(self)
    }

    /// Replaces the struct declarations of a call with `count` arguments,
    /// keeping the 64-bit and floating-point ones.
    pub(crate) fn with_structs(
        mut self,
        count: usize,
        structs: impl IntoIterator<Item = (usize, Shape)>,
    ) -> Result<Self, InvalidDeclaration> {
        for class in &mut self.arguments {
            if class.shape().is_some() {
                *class = Class::Integer;
            }
        }
        let declared = count.min(MAX_ARGUMENTS);
        for (index, shape) in structs {
            let slot = self
                .arguments
                .get_mut(..declared)
                .and_then(|slots| slots.get_mut(index))
                .ok_or(InvalidDeclaration {
                    index,
                    reason: "the struct argument index is out of range",
                })?;
            match *slot {
                Class::Integer => {}
                Class::Wide => return Err(wide_struct(index)),
                Class::F32 | Class::F64 => return Err(float_struct(index)),
                Class::Struct(_) => {
                    return Err(InvalidDeclaration {
                        index,
                        reason: "the struct argument index is repeated",
                    });
                }
            }
            *slot = Class::Struct(shape);
        }
        Ok(self)
    }

    /// Replaces the declared return type with a floating-point type, or
    /// with an integer for `None`.
    pub(crate) fn with_result(self, result: Option<Float>) -> Self {
        Self {
            result: result.map_or(Return::Integer, Return::Float),
            ..self
        }
    }

    /// Replaces the declared return type with a struct.
    pub(crate) fn with_struct_result(self, shape: Shape) -> Self {
        Self {
            result: Return::Struct(shape),
            ..self
        }
    }

    /// Declares the function variadic with `fixed` named parameters out of
    /// `count` arguments.
    pub(crate) fn with_variadic(
        self,
        count: usize,
        fixed: usize,
    ) -> Result<Self, InvalidDeclaration> {
        if fixed > count {
            return Err(InvalidDeclaration {
                index: fixed,
                reason: "a variadic function cannot have more named parameters than arguments",
            });
        }
        let classes = Self {
            fixed: Some(fixed),
            ..self
        };
        classes.check_variadic()?;
        Ok(classes)
    }

    /// Refuses a `float` among the variadic arguments: C passes it as a
    /// `double`.
    fn check_variadic(&self) -> Result<(), InvalidDeclaration> {
        let Some(fixed) = self.fixed else {
            return Ok(());
        };
        for (index, class) in self.arguments.iter().enumerate().skip(fixed) {
            if *class == Class::F32 {
                return Err(InvalidDeclaration {
                    index,
                    reason: "a float passed to a variadic function is promoted to double; declare it Float::F64",
                });
            }
        }
        Ok(())
    }

    /// Returns the class of argument `index`.
    pub(crate) fn class(&self, index: usize) -> Class {
        self.arguments.get(index).copied().unwrap_or_default()
    }

    /// Returns the declared floating-point return type.
    pub(crate) fn result(&self) -> Option<Float> {
        match self.result {
            Return::Float(float) => Some(float),
            Return::Integer | Return::Struct(_) => None,
        }
    }

    /// Returns the shape of a declared struct return.
    pub(crate) fn struct_result(&self) -> Option<Shape> {
        match self.result {
            Return::Struct(shape) => Some(shape),
            Return::Integer | Return::Float(_) => None,
        }
    }

    /// Returns the number of named parameters of a variadic function.
    #[cfg(any(target_arch = "x86", target_os = "linux", test))]
    pub(crate) fn variadic(&self) -> Option<usize> {
        self.fixed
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

    /// Returns `true` when the call declares a struct argument or return.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn has_struct(&self) -> bool {
        self.struct_result().is_some() || self.arguments.iter().any(|class| class.shape().is_some())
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

    /// Refuses a struct result buffer that is not exactly the size of the
    /// declared struct return, or not empty without one.
    pub(crate) fn check_result_buffer(&self, count: usize, len: usize) -> Result<(), SysError> {
        let expected = self.struct_result().map_or(0, |shape| shape.size);
        if len == expected {
            Ok(())
        } else {
            Err(SysError::InvalidArgument {
                index: count,
                reason: "the result buffer must be exactly the size of the declared struct return",
            })
        }
    }

    /// Refuses a struct argument whose placeholder slot is not 0, which
    /// catches a declaration at the wrong index.
    pub(crate) fn check_struct_slots(&self, values: &[u64]) -> Result<(), InvalidDeclaration> {
        for (index, value) in values.iter().enumerate() {
            if self.class(index).shape().is_some() && *value != 0 {
                return Err(InvalidDeclaration {
                    index,
                    reason: "the slot of a struct argument is a placeholder and must be 0",
                });
            }
        }
        Ok(())
    }

    /// Assigns the arguments the SysV AMD64 way: integers into the integer
    /// registers in order, floating-point values into `XMM0` and on in
    /// order, a struct into the registers its eightbytes need when they are
    /// all free and onto the stack otherwise, and every argument that finds
    /// no register onto the stack in argument order. A struct returned in
    /// memory takes `RDI` for its hidden pointer first.
    ///
    /// Only the first [`MAX_ARGUMENTS`] values are placed. The caller has run
    /// [`Classes::check_f32`]; `structs` holds the bytes of every struct
    /// argument.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn sysv(&self, values: &[u64], structs: &StructBytes<'_>) -> SysV {
        let mut split = SysV::new();
        if self
            .struct_result()
            .is_some_and(|shape| shape.sysv.is_none())
        {
            split.hidden = true;
            split.registers = 1;
        }
        for (index, value) in values.iter().take(MAX_ARGUMENTS).enumerate() {
            match self.class(index) {
                Class::Integer | Class::Wide => split.integer(*value),
                Class::F32 | Class::F64 => split.vector(*value),
                Class::Struct(shape) => {
                    let bytes = structs.get(index).copied().unwrap_or(&[]);
                    split.aggregate(shape, bytes);
                }
            }
        }
        split
    }

    /// Masks a raw 64-bit result to the declared return type: an `f32` read
    /// from `XMM0` keeps only its low 32 bits.
    pub(crate) fn mask_result(&self, raw: u64) -> u64 {
        match self.result {
            Return::Float(Float::F32) => raw & u64::from(u32::MAX),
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

/// The refusal of an argument declared both 64-bit and a struct.
fn wide_struct(index: usize) -> InvalidDeclaration {
    InvalidDeclaration {
        index,
        reason: "the argument is declared both 64-bit and a struct",
    }
}

/// The refusal of an argument declared both floating-point and a struct.
fn float_struct(index: usize) -> InvalidDeclaration {
    InvalidDeclaration {
        index,
        reason: "the argument is declared both floating-point and a struct",
    }
}

/// The refusal of an `f32` value wider than 32 bits.
pub(crate) fn f32_too_wide(index: usize) -> InvalidDeclaration {
    InvalidDeclaration {
        index,
        reason: "an f32 argument carries its bits in the low 32 bits of its slot",
    }
}

/// SysV AMD64 integer argument registers: `RDI`, `RSI`, `RDX`, `RCX`, `R8`,
/// `R9`.
#[cfg(any(target_os = "linux", test))]
pub(crate) const SYSV_INTEGER_REGISTERS: usize = 6;

/// SysV AMD64 vector argument registers: `XMM0` to `XMM7`.
#[cfg(any(target_os = "linux", test))]
pub(crate) const SYSV_VECTOR_REGISTERS: usize = 8;

/// The most stack eightbytes six arguments can need: each a largest struct
/// plus one eightbyte to reach a 16-byte boundary.
#[cfg(any(target_os = "linux", test))]
pub(crate) const MAX_SYSV_STACK: usize = MAX_ARGUMENTS * (MAX_STRUCT_SIZE / 8 + 1);

/// The SysV AMD64 register and stack assignment of one call.
///
/// The stack eightbytes live in a fixed array, so building it never
/// allocates; an in-process call made from inside a hook relies on that.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SysV {
    /// `RDI`, `RSI`, `RDX`, `RCX`, `R8`, `R9`, in that order.
    pub(crate) integers: [u64; SYSV_INTEGER_REGISTERS],
    /// `XMM0` to `XMM7`, low 64 bits.
    pub(crate) xmm: [u64; SYSV_VECTOR_REGISTERS],
    /// How many integer registers carry arguments.
    pub(crate) registers: usize,
    /// How many vector registers carry arguments; `AL` for a variadic callee.
    pub(crate) vectors: usize,
    /// `RDI` carries the address of the buffer a struct is returned in.
    pub(crate) hidden: bool,
    stack: [u64; MAX_SYSV_STACK],
    stack_len: usize,
}

#[cfg(any(target_os = "linux", test))]
impl SysV {
    /// An assignment with nothing in it.
    fn new() -> Self {
        Self {
            integers: [0; SYSV_INTEGER_REGISTERS],
            xmm: [0; SYSV_VECTOR_REGISTERS],
            registers: 0,
            vectors: 0,
            hidden: false,
            stack: [0; MAX_SYSV_STACK],
            stack_len: 0,
        }
    }

    /// The stack eightbytes, in order from the lowest address. The first one
    /// is at `RSP + 8` at the callee's entry, on a 16-byte boundary.
    pub(crate) fn stack(&self) -> &[u64] {
        self.stack.get(..self.stack_len).unwrap_or(&[])
    }

    /// Points `RDI` at the struct return buffer when the call has one.
    pub(crate) fn set_hidden(&mut self, address: u64) {
        if self.hidden
            && let Some(rdi) = self.integers.first_mut()
        {
            *rdi = address;
        }
    }

    /// Places an integer in the next integer register or on the stack.
    fn integer(&mut self, value: u64) {
        match self.integers.get_mut(self.registers) {
            Some(slot) => {
                *slot = value;
                self.registers += 1;
            }
            None => self.push(value),
        }
    }

    /// Places a floating-point value in the next vector register or on the
    /// stack.
    fn vector(&mut self, value: u64) {
        match self.xmm.get_mut(self.vectors) {
            Some(slot) => {
                *slot = value;
                self.vectors += 1;
            }
            None => self.push(value),
        }
    }

    /// Places a struct in registers when all the ones it needs are free, and
    /// on the stack otherwise.
    fn aggregate(&mut self, shape: Shape, bytes: &[u8]) {
        let fits = shape.sysv_registers().is_some_and(|(integers, vectors)| {
            self.registers + integers <= SYSV_INTEGER_REGISTERS
                && self.vectors + vectors <= SYSV_VECTOR_REGISTERS
        });
        match shape.sysv {
            Some(classes) if fits => {
                for (index, class) in classes.iter().enumerate() {
                    let word = word64(bytes, index);
                    match class {
                        Eightbyte::Integer => self.integer(word),
                        Eightbyte::Sse => self.vector(word),
                        Eightbyte::Padding => {}
                    }
                }
            }
            _ => {
                if shape.sysv_stack_align16() && !self.stack_len.is_multiple_of(2) {
                    self.push(0);
                }
                for index in 0..shape.size.div_ceil(8) {
                    self.push(word64(bytes, index));
                }
            }
        }
    }

    /// Appends a stack eightbyte. The array holds the most six arguments can
    /// need, so nothing is ever dropped.
    fn push(&mut self, value: u64) {
        debug_assert!(self.stack_len < MAX_SYSV_STACK, "stack image overflow");
        if let Some(slot) = self.stack.get_mut(self.stack_len) {
            *slot = value;
            self.stack_len += 1;
        }
    }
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
        let split = classes.sysv(&[10, 11, 12, 13, 14, 15], &NO_STRUCTS);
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

    use crate::structs::Scalar;

    fn shape(size: usize, align: usize, fields: &[(usize, Scalar)]) -> Shape {
        StructLayout::new(size, align, fields)
            .expect("valid layout")
            .shape()
    }

    fn pair() -> StructLayout {
        StructLayout::new(8, 4, &[(0, Scalar::I32), (4, Scalar::I32)]).expect("layout")
    }

    #[test]
    fn struct_declarations_conflict_with_the_scalar_ones() {
        let point = shape(8, 4, &[(0, Scalar::F32), (4, Scalar::F32)]);
        let classes = Classes::default()
            .with_structs(3, [(1, point)])
            .expect("declared");
        assert_eq!(classes.class(1), Class::Struct(point));
        assert_eq!(classes.with_wide(3, &[1]), Err(wide_struct(1)));
        assert_eq!(
            classes.with_floats(3, &[(1, Float::F64)]),
            Err(float_struct(1))
        );
        assert_eq!(
            classes.with_structs(3, [(0, point), (0, point)]),
            Err(InvalidDeclaration {
                index: 0,
                reason: "the struct argument index is repeated"
            })
        );
        assert_eq!(
            classes.with_structs(3, [(3, point)]),
            Err(InvalidDeclaration {
                index: 3,
                reason: "the struct argument index is out of range"
            })
        );
        let floats = Classes::default()
            .with_floats(3, &[(2, Float::F32)])
            .expect("float");
        assert_eq!(floats.with_structs(3, [(2, point)]), Err(float_struct(2)));
        let wide = Classes::default().with_wide(3, &[0]).expect("wide");
        assert_eq!(wide.with_structs(3, [(0, point)]), Err(wide_struct(0)));
        // A new struct list replaces the old one and keeps the others.
        let replaced = floats
            .with_structs(3, [(0, point)])
            .and_then(|classes| classes.with_structs(3, [(1, point)]))
            .expect("replaced");
        assert_eq!(replaced.class(0), Class::Integer);
        assert_eq!(replaced.class(1), Class::Struct(point));
        assert_eq!(replaced.class(2), Class::F32);
        assert!(replaced.has_struct());
        assert!(!Classes::default().has_struct());
    }

    #[test]
    fn a_prototype_resolves_structs_the_return_and_the_variadic_part() {
        let layout = pair();
        let values = [(1, StructValue::new(layout.clone(), &[0; 8]).expect("value"))];
        let prototype = Prototype::new()
            .with_struct_arguments(&values)
            .with_struct_return(&layout)
            .with_variadic(1);
        assert_eq!(prototype.struct_arguments().len(), 1);
        assert_eq!(prototype.struct_return(), Some(&layout));
        let classes =
            Classes::resolve_prototype(2, &Signature::default(), &prototype).expect("resolved");
        assert_eq!(classes.class(1), Class::Struct(layout.shape()));
        assert_eq!(classes.struct_result(), Some(layout.shape()));
        assert_eq!(classes.result(), None);
        assert_eq!(classes.variadic(), Some(1));
        assert_eq!(Prototype::new(), Prototype::default());

        let both_returns = Signature {
            float_return: Some(Float::F64),
            ..Signature::default()
        };
        assert!(matches!(
            Classes::resolve_prototype(2, &both_returns, &prototype),
            Err(SysError::Unsupported { .. })
        ));
        let out_of_range = Prototype::new().with_struct_arguments(&values);
        assert!(matches!(
            Classes::resolve_prototype(1, &Signature::default(), &out_of_range),
            Err(SysError::InvalidArgument { index: 1, .. })
        ));
    }

    #[test]
    fn variadic_declarations_are_checked() {
        let classes = Classes::default()
            .with_floats(3, &[(0, Float::F32), (2, Float::F64)])
            .expect("floats");
        // A named float is fine; a variadic one must be a double.
        assert!(classes.with_variadic(3, 1).is_ok());
        assert_eq!(
            classes
                .with_variadic(3, 0)
                .map(|classes| classes.variadic()),
            Err(InvalidDeclaration {
                index: 0,
                reason: "a float passed to a variadic function is promoted to double; declare it Float::F64"
            })
        );
        assert_eq!(
            classes
                .with_variadic(3, 4)
                .map(|classes| classes.variadic()),
            Err(InvalidDeclaration {
                index: 4,
                reason: "a variadic function cannot have more named parameters than arguments"
            })
        );
        // The check also runs when the floats are declared after.
        let variadic = Classes::default().with_variadic(3, 1).expect("variadic");
        assert_eq!(
            variadic
                .with_floats(3, &[(1, Float::F32)])
                .map(|c| c.variadic()),
            Err(InvalidDeclaration {
                index: 1,
                reason: "a float passed to a variadic function is promoted to double; declare it Float::F64"
            })
        );
        assert_eq!(variadic.variadic(), Some(1));
    }

    #[test]
    fn return_declarations_replace_each_other() {
        let point = shape(8, 4, &[(0, Scalar::F32), (4, Scalar::F32)]);
        let classes = Classes::default().with_struct_result(point);
        assert_eq!(classes.struct_result(), Some(point));
        let float = classes.with_result(Some(Float::F32));
        assert_eq!(float.struct_result(), None);
        assert_eq!(float.result(), Some(Float::F32));
        assert_eq!(float.with_result(None).result(), None);
    }

    #[test]
    fn struct_slots_must_be_zero() {
        let classes = Classes::default()
            .with_structs(2, [(1, pair().shape())])
            .expect("declared");
        assert!(classes.check_struct_slots(&[7, 0]).is_ok());
        assert_eq!(
            classes.check_struct_slots(&[7, 1]),
            Err(InvalidDeclaration {
                index: 1,
                reason: "the slot of a struct argument is a placeholder and must be 0"
            })
        );
    }

    #[test]
    fn struct_bytes_are_indexed_by_argument() {
        let values = [
            (2, StructValue::new(pair(), &[1; 8]).expect("value")),
            (9, StructValue::new(pair(), &[2; 8]).expect("value")),
        ];
        let bytes = struct_bytes(&values);
        assert_eq!(bytes[2], &[1; 8]);
        assert!(bytes[0].is_empty() && bytes[5].is_empty());
    }

    /// Lays out `values` with `structs` declared at their indices.
    fn sysv_with(values: &[u64], structs: &[(usize, Shape, &[u8])], result: Option<Shape>) -> SysV {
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
        classes.sysv(values, &bytes)
    }

    #[test]
    fn sysv_passes_small_structs_in_registers_by_eightbyte() {
        let doubles = shape(16, 8, &[(0, Scalar::F64), (8, Scalar::F64)]);
        let mixed = shape(16, 8, &[(0, Scalar::I64), (8, Scalar::F64)]);
        let a = [1u64.to_le_bytes(), 2u64.to_le_bytes()].concat();
        let b = [3u64.to_le_bytes(), 4u64.to_le_bytes()].concat();
        let split = sysv_with(&[9, 0, 0], &[(1, doubles, &a), (2, mixed, &b)], None);
        assert_eq!(split.integers[..2], [9, 3]);
        assert_eq!(split.xmm[..3], [1, 2, 4]);
        assert_eq!((split.registers, split.vectors), (2, 3));
        assert!(split.stack().is_empty());
        assert!(!split.hidden);
    }

    #[test]
    fn sysv_puts_large_structs_and_overflow_on_the_stack() {
        let large = shape(
            24,
            8,
            &[(0, Scalar::I64), (8, Scalar::I64), (16, Scalar::I64)],
        );
        let bytes: Vec<u8> = (1..=24).collect();
        let split = sysv_with(&[0, 5], &[(0, large, &bytes)], None);
        assert_eq!(split.integers[0], 5);
        assert_eq!(
            split.stack(),
            &[word64(&bytes, 0), word64(&bytes, 1), word64(&bytes, 2)]
        );

        // Three two-register structs take six integer registers; the fourth
        // goes on the stack whole, and the integer after it as well.
        let two = shape(16, 8, &[(0, Scalar::I64), (8, Scalar::I64)]);
        let value = [7u64.to_le_bytes(), 8u64.to_le_bytes()].concat();
        let split = sysv_with(
            &[0, 0, 0, 0, 6],
            &[
                (0, two, &value),
                (1, two, &value),
                (2, two, &value),
                (3, two, &value),
            ],
            None,
        );
        assert_eq!(split.integers, [7, 8, 7, 8, 7, 8]);
        assert_eq!(split.stack(), &[7, 8, 6]);

        // With one integer register left, a two-register struct goes on the
        // stack and the next integer still takes the register.
        let split = sysv_with(&[1, 2, 3, 4, 5, 0], &[(5, two, &value)], None);
        assert_eq!(split.registers, 5);
        assert_eq!(split.stack(), &[7, 8]);
    }

    #[test]
    fn sysv_aligns_16_byte_aligned_stack_structs() {
        let large = shape(24, 8, &[(0, Scalar::I64)]);
        let aligned = shape(32, 16, &[(0, Scalar::I64)]);
        let first = [1u8; 24];
        let second = [2u8; 32];
        let split = sysv_with(&[0, 0], &[(0, large, &first), (1, aligned, &second)], None);
        // Three eightbytes, one of padding, then four on a 16-byte boundary.
        assert_eq!(split.stack().len(), 8);
        assert_eq!(split.stack()[3], 0);
        assert_eq!(split.stack()[4], word64(&second, 0));
    }

    #[test]
    fn sysv_memory_returns_take_rdi() {
        let large = shape(24, 8, &[(0, Scalar::I64)]);
        let mut split = sysv_with(&[1, 2], &[], Some(large));
        assert!(split.hidden);
        assert_eq!(split.integers[..3], [0, 1, 2]);
        split.set_hidden(0x7000);
        assert_eq!(split.integers[0], 0x7000);
        // A register-sized return keeps RDI for the first argument.
        let small = shape(16, 8, &[(0, Scalar::F64), (8, Scalar::F64)]);
        let mut split = sysv_with(&[1, 2], &[], Some(small));
        assert!(!split.hidden);
        split.set_hidden(0x7000);
        assert_eq!(split.integers[..2], [1, 2]);
    }

    #[test]
    fn sysv_uses_eight_vector_registers_then_the_stack() {
        let doubles = shape(16, 8, &[(0, Scalar::F64), (8, Scalar::F64)]);
        let value = [1u64.to_le_bytes(), 2u64.to_le_bytes()].concat();
        let split = sysv_with(
            &[0, 0, 0, 0, 0],
            &[
                (0, doubles, &value),
                (1, doubles, &value),
                (2, doubles, &value),
                (3, doubles, &value),
                (4, doubles, &value),
            ],
            None,
        );
        assert_eq!(split.vectors, 8);
        assert_eq!(split.stack(), &[1, 2]);
    }
}
