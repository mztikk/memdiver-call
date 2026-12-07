//! Structs passed and returned by value.
//!
//! A [`StructLayout`] describes a C struct (or union) by its size, its
//! alignment and the scalar fields that fill it; bytes no field covers are
//! padding. Each convention places a struct its own way, and the layout is
//! what lets the backends decide:
//!
//! - `x86`: a struct argument is copied onto the stack, padded to four
//!   bytes. A struct of 1, 2, 4 or 8 bytes is returned in `EDX:EAX`; any
//!   other is written through a hidden pointer, the first stack argument.
//! - Microsoft x64: a struct of 1, 2, 4 or 8 bytes travels as an integer of
//!   that size, any other as a pointer to a copy the caller makes. The
//!   return follows the same split, with the hidden pointer in `RCX`.
//! - SysV AMD64: a struct of at most 16 bytes whose fields are naturally
//!   aligned goes in up to two registers, one per eightbyte, an integer
//!   register when the eightbyte holds an integer and a vector register when
//!   it holds only floating-point values; a larger one, or one that does not
//!   fit in the registers left, is copied onto the stack. The return uses
//!   `RAX`/`RDX` and `XMM0`/`XMM1` the same way, or a hidden pointer in `RDI`.

use std::error::Error as StdError;
use std::fmt;

use crate::types::Float;

/// The largest struct, in bytes, that can be passed or returned by value.
pub const MAX_STRUCT_SIZE: usize = 128;

/// The largest struct alignment, in bytes, a layout may declare.
const MAX_ALIGN: usize = 16;

/// The type of one field of a [`StructLayout`].
///
/// Pointers are [`Scalar::I32`] in a 32-bit target and [`Scalar::I64`] in a
/// 64-bit one; signedness does not change how a struct is passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scalar {
    /// An 8-bit integer (`char`, `int8_t`, `uint8_t`, `bool`).
    I8,
    /// A 16-bit integer.
    I16,
    /// A 32-bit integer, or a pointer in a 32-bit target.
    I32,
    /// A 64-bit integer, or a pointer in a 64-bit target.
    I64,
    /// A `float`.
    F32,
    /// A `double`.
    F64,
}

impl Scalar {
    /// Returns the size of the field in bytes.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::I8 => 1,
            Self::I16 => 2,
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 => 8,
        }
    }

    /// Returns `true` for `float` and `double`.
    #[must_use]
    pub const fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
}

/// Why a [`StructLayout`] or [`StructValue`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutError {
    reason: &'static str,
}

impl LayoutError {
    const fn new(reason: &'static str) -> Self {
        Self { reason }
    }

    /// Returns why the layout was refused.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid struct layout: {}", self.reason)
    }
}

impl StdError for LayoutError {}

/// The layout of a C struct or union passed or returned by value.
///
/// `size` and `align` are the type's `sizeof` and `alignof`. `fields` lists
/// every scalar the type holds, with its byte offset: flatten nested structs
/// and arrays into their scalars (an `int[2]` at offset 8 is `(8, I32)` and
/// `(12, I32)`), and list each member of a union at its offset. Bytes that no
/// field covers are padding. The SysV AMD64 convention reads the fields to
/// choose between integer and vector registers, so a field left out can move
/// the struct to the wrong register there; the other conventions use only
/// the size and the alignment.
///
/// A field whose offset is not a multiple of its size (a packed struct) is
/// accepted; SysV AMD64 then passes the struct on the stack, as the ABI
/// requires.
///
/// ```
/// use memdiver_call_sys::{Scalar, StructLayout};
///
/// // struct Vector3 { float x, y, z; };
/// let vector3 = StructLayout::new(12, 4, &[(0, Scalar::F32), (4, Scalar::F32), (8, Scalar::F32)])?;
/// assert_eq!(vector3.size(), 12);
/// # Ok::<(), memdiver_call_sys::LayoutError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StructLayout {
    size: usize,
    align: usize,
    fields: Vec<(usize, Scalar)>,
}

impl StructLayout {
    /// Describes a struct of `size` bytes aligned to `align` bytes, holding
    /// `fields` as `(offset, type)` pairs.
    ///
    /// # Errors
    ///
    /// Returns a [`LayoutError`] when `size` is zero or larger than
    /// [`MAX_STRUCT_SIZE`], when `align` is not a power of two up to 16 or
    /// does not divide `size`, when there are no fields, or when a field
    /// extends past the end of the struct.
    pub fn new(size: usize, align: usize, fields: &[(usize, Scalar)]) -> Result<Self, LayoutError> {
        if size == 0 {
            return Err(LayoutError::new(
                "a struct passed by value has at least one byte",
            ));
        }
        if size > MAX_STRUCT_SIZE {
            return Err(LayoutError::new(
                "a struct passed by value is at most 128 bytes",
            ));
        }
        if !align.is_power_of_two() || align > MAX_ALIGN {
            return Err(LayoutError::new(
                "the alignment must be a power of two of at most 16 bytes",
            ));
        }
        if !size.is_multiple_of(align) {
            return Err(LayoutError::new(
                "the size of a struct is a multiple of its alignment",
            ));
        }
        if fields.is_empty() {
            return Err(LayoutError::new("a struct has at least one field"));
        }
        for &(offset, scalar) in fields {
            if offset
                .checked_add(scalar.size())
                .is_none_or(|end| end > size)
            {
                return Err(LayoutError::new(
                    "a field extends past the end of the struct",
                ));
            }
        }
        Ok(Self {
            size,
            align,
            fields: fields.to_vec(),
        })
    }

    /// Returns the size in bytes.
    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Returns the alignment in bytes.
    #[must_use]
    pub fn align(&self) -> usize {
        self.align
    }

    /// Returns the fields as `(offset, type)` pairs.
    #[must_use]
    pub fn fields(&self) -> &[(usize, Scalar)] {
        &self.fields
    }

    /// Resolves the layout into what the conventions need.
    pub(crate) fn shape(&self) -> Shape {
        Shape {
            size: self.size,
            align: self.align,
            sysv: self.sysv_classes(),
            single_float: self.single_float(),
        }
    }

    /// Classifies the eightbytes the SysV AMD64 way, or returns `None` when
    /// the struct is passed in memory: larger than two eightbytes, or with a
    /// field that is not naturally aligned.
    fn sysv_classes(&self) -> Option<[Eightbyte; 2]> {
        if self.size > 16 {
            return None;
        }
        let mut classes = [Eightbyte::Padding; 2];
        for &(offset, scalar) in &self.fields {
            if offset % scalar.size() != 0 {
                return None;
            }
            // A naturally aligned scalar of at most eight bytes lies inside
            // one eightbyte.
            let class = classes.get_mut(offset / 8)?;
            *class = match (*class, scalar.is_float()) {
                (Eightbyte::Integer, _) | (_, false) => Eightbyte::Integer,
                (Eightbyte::Padding | Eightbyte::Sse, true) => Eightbyte::Sse,
            };
        }
        Some(classes)
    }

    /// Returns the floating-point type when the struct is a single `float`
    /// or `double` and nothing else.
    fn single_float(&self) -> Option<Float> {
        let float = match self.fields.first()? {
            (0, Scalar::F32) if self.size == 4 => Float::F32,
            (0, Scalar::F64) if self.size == 8 => Float::F64,
            _ => return None,
        };
        let only = self.fields.iter().all(|field| *field == self.fields[0]);
        only.then_some(float)
    }
}

/// A struct argument: its layout and the bytes of its value.
///
/// ```
/// use memdiver_call_sys::{Scalar, StructLayout, StructValue};
///
/// // struct Pair { int a; int b; } = { 1, 2 }
/// let pair = StructLayout::new(8, 4, &[(0, Scalar::I32), (4, Scalar::I32)])?;
/// let bytes = [1u32.to_le_bytes(), 2u32.to_le_bytes()].concat();
/// let value = StructValue::new(pair, &bytes)?;
/// assert_eq!(value.bytes(), bytes.as_slice());
/// # Ok::<(), memdiver_call_sys::LayoutError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StructValue {
    layout: StructLayout,
    bytes: Vec<u8>,
}

impl StructValue {
    /// Pairs `layout` with the `bytes` of a value of that type, in the
    /// target's byte order (little-endian), padding included.
    ///
    /// # Errors
    ///
    /// Returns a [`LayoutError`] when `bytes` is not exactly
    /// [`StructLayout::size`] bytes long.
    pub fn new(layout: StructLayout, bytes: &[u8]) -> Result<Self, LayoutError> {
        if bytes.len() != layout.size {
            return Err(LayoutError::new(
                "the value must be exactly the size of its layout",
            ));
        }
        Ok(Self {
            layout,
            bytes: bytes.to_vec(),
        })
    }

    /// Returns the layout.
    #[must_use]
    pub fn layout(&self) -> &StructLayout {
        &self.layout
    }

    /// Returns the bytes of the value.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// What a SysV AMD64 eightbyte of a struct holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Eightbyte {
    /// Only padding: no register carries it.
    Padding,
    /// An integer or a pointer, possibly with floating-point values: an
    /// integer register.
    Integer,
    /// Only floating-point values: a vector register.
    Sse,
}

/// A [`StructLayout`] resolved for the conventions, without allocating.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Shape {
    /// Size in bytes, at most [`MAX_STRUCT_SIZE`].
    pub(crate) size: usize,
    /// Alignment in bytes, at most 16.
    pub(crate) align: usize,
    /// The SysV AMD64 eightbyte classes, or `None` for a struct passed in
    /// memory.
    pub(crate) sysv: Option<[Eightbyte; 2]>,
    /// The type of a struct that holds a single `float` or `double`.
    pub(crate) single_float: Option<Float>,
}

impl Shape {
    /// Returns `true` when `x86` returns the struct in `EDX:EAX` and
    /// Microsoft x64 passes or returns it as an integer: 1, 2, 4 or 8 bytes.
    pub(crate) fn is_register_sized(self) -> bool {
        matches!(self.size, 1 | 2 | 4 | 8)
    }

    /// Returns how many integer and vector registers SysV AMD64 needs for
    /// the struct, or `None` when it is passed in memory.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn sysv_registers(self) -> Option<(usize, usize)> {
        let classes = self.sysv?;
        let integers = classes
            .iter()
            .filter(|class| **class == Eightbyte::Integer)
            .count();
        let vectors = classes
            .iter()
            .filter(|class| **class == Eightbyte::Sse)
            .count();
        Some((integers, vectors))
    }

    /// Returns `true` when SysV AMD64 places the struct, if it goes on the
    /// stack, on a 16-byte boundary.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn sysv_stack_align16(self) -> bool {
        self.align >= 16
    }
}

/// Returns eightbyte `index` of `bytes`, zero-extended past the end.
#[cfg(any(target_arch = "x86_64", test))]
pub(crate) fn word64(bytes: &[u8], index: usize) -> u64 {
    let mut word = [0u8; 8];
    let start = index.saturating_mul(8);
    if let Some(chunk) = bytes.get(start..) {
        for (slot, byte) in word.iter_mut().zip(chunk) {
            *slot = *byte;
        }
    }
    u64::from_le_bytes(word)
}

/// Returns dword `index` of `bytes`, zero-extended past the end.
#[cfg(any(target_arch = "x86", target_os = "linux", test))]
pub(crate) fn word32(bytes: &[u8], index: usize) -> u32 {
    let mut word = [0u8; 4];
    let start = index.saturating_mul(4);
    if let Some(chunk) = bytes.get(start..) {
        for (slot, byte) in word.iter_mut().zip(chunk) {
            *slot = *byte;
        }
    }
    u32::from_le_bytes(word)
}

/// Writes the low `result.len()` bytes of the little-endian `value`.
pub(crate) fn store_low(result: &mut [u8], value: u64) {
    for (slot, byte) in result.iter_mut().zip(value.to_le_bytes()) {
        *slot = byte;
    }
}

/// Writes a SysV AMD64 register return into `result`: each eightbyte comes
/// from the next integer register (`RAX`, then `RDX`) or the next vector
/// register (`XMM0`, then `XMM1`) by its class.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn store_sysv(
    result: &mut [u8],
    classes: [Eightbyte; 2],
    integers: [u64; 2],
    vectors: [u64; 2],
) {
    let mut next_integer = integers.iter();
    let mut next_vector = vectors.iter();
    for (index, class) in classes.iter().enumerate() {
        let value = match class {
            Eightbyte::Integer => next_integer.next().copied().unwrap_or(0),
            Eightbyte::Sse => next_vector.next().copied().unwrap_or(0),
            Eightbyte::Padding => 0,
        };
        if let Some(chunk) = result.get_mut(index * 8..)
            && !chunk.is_empty()
        {
            let end = chunk.len().min(8);
            if let Some(chunk) = chunk.get_mut(..end) {
                store_low(chunk, value);
            }
        }
    }
}

/// Rounds `value` up to a multiple of `align`, a power of two.
pub(crate) const fn round_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(size: usize, align: usize, fields: &[(usize, Scalar)]) -> StructLayout {
        StructLayout::new(size, align, fields).expect("valid layout")
    }

    #[test]
    fn scalars_know_their_size_and_kind() {
        assert_eq!(Scalar::I8.size(), 1);
        assert_eq!(Scalar::I16.size(), 2);
        assert_eq!(Scalar::I32.size(), 4);
        assert_eq!(Scalar::F32.size(), 4);
        assert_eq!(Scalar::I64.size(), 8);
        assert_eq!(Scalar::F64.size(), 8);
        assert!(Scalar::F32.is_float() && Scalar::F64.is_float());
        assert!(!Scalar::I64.is_float());
    }

    #[test]
    fn invalid_layouts_are_refused_with_a_reason() {
        let refused = |size, align, fields: &[(usize, Scalar)]| {
            StructLayout::new(size, align, fields)
                .expect_err("refused")
                .reason()
        };
        assert_eq!(
            refused(0, 1, &[(0, Scalar::I8)]),
            "a struct passed by value has at least one byte"
        );
        assert_eq!(
            refused(136, 8, &[(0, Scalar::I8)]),
            "a struct passed by value is at most 128 bytes"
        );
        assert_eq!(
            refused(8, 3, &[(0, Scalar::I8)]),
            "the alignment must be a power of two of at most 16 bytes"
        );
        assert_eq!(
            refused(32, 32, &[(0, Scalar::I8)]),
            "the alignment must be a power of two of at most 16 bytes"
        );
        assert_eq!(
            refused(6, 4, &[(0, Scalar::I8)]),
            "the size of a struct is a multiple of its alignment"
        );
        assert_eq!(refused(4, 4, &[]), "a struct has at least one field");
        assert_eq!(
            refused(4, 4, &[(2, Scalar::I32)]),
            "a field extends past the end of the struct"
        );
        assert_eq!(
            refused(4, 4, &[(usize::MAX, Scalar::I32)]),
            "a field extends past the end of the struct"
        );
        let error = StructLayout::new(0, 1, &[]).expect_err("refused");
        assert_eq!(
            error.to_string(),
            "invalid struct layout: a struct passed by value has at least one byte"
        );
        assert!(StructLayout::new(128, 16, &[(120, Scalar::F64)]).is_ok());
    }

    #[test]
    fn a_value_must_match_its_layout() {
        let pair = layout(8, 4, &[(0, Scalar::I32), (4, Scalar::I32)]);
        assert_eq!(
            StructValue::new(pair.clone(), &[0; 7])
                .expect_err("short")
                .reason(),
            "the value must be exactly the size of its layout"
        );
        let value = StructValue::new(pair.clone(), &[1, 2, 3, 4, 5, 6, 7, 8]).expect("value");
        assert_eq!(value.layout(), &pair);
        assert_eq!(value.bytes(), &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn sysv_classifies_each_eightbyte_by_its_fields() {
        use Eightbyte::{Integer, Padding, Sse};
        // struct { double x, y; }
        assert_eq!(
            layout(16, 8, &[(0, Scalar::F64), (8, Scalar::F64)])
                .shape()
                .sysv,
            Some([Sse, Sse])
        );
        // struct { float x, y, z; }: two floats share the first eightbyte.
        assert_eq!(
            layout(
                12,
                4,
                &[(0, Scalar::F32), (4, Scalar::F32), (8, Scalar::F32)]
            )
            .shape()
            .sysv,
            Some([Sse, Sse])
        );
        // struct { int a; float b; double c; }: a mixed eightbyte is INTEGER.
        assert_eq!(
            layout(
                16,
                8,
                &[(0, Scalar::I32), (4, Scalar::F32), (8, Scalar::F64)]
            )
            .shape()
            .sysv,
            Some([Integer, Sse])
        );
        // struct { double d; long l; }
        assert_eq!(
            layout(16, 8, &[(0, Scalar::F64), (8, Scalar::I64)])
                .shape()
                .sysv,
            Some([Sse, Integer])
        );
        // struct { char c; }: one eightbyte.
        assert_eq!(
            layout(1, 1, &[(0, Scalar::I8)]).shape().sysv,
            Some([Integer, Padding])
        );
        // struct alignas(16) { double d; }: the second eightbyte is padding.
        assert_eq!(
            layout(16, 16, &[(0, Scalar::F64)]).shape().sysv,
            Some([Sse, Padding])
        );
        // Larger than two eightbytes: memory.
        assert_eq!(
            layout(
                24,
                8,
                &[(0, Scalar::I64), (8, Scalar::I64), (16, Scalar::I64)]
            )
            .shape()
            .sysv,
            None
        );
        // A packed field: memory.
        assert_eq!(
            layout(5, 1, &[(0, Scalar::I8), (1, Scalar::I32)])
                .shape()
                .sysv,
            None
        );
    }

    #[test]
    fn register_counts_follow_the_classes() {
        let mixed = layout(16, 8, &[(0, Scalar::I64), (8, Scalar::F64)]).shape();
        assert_eq!(mixed.sysv_registers(), Some((1, 1)));
        let memory = layout(32, 8, &[(0, Scalar::I64)]).shape();
        assert_eq!(memory.sysv_registers(), None);
        let aligned = layout(16, 16, &[(0, Scalar::F64)]).shape();
        assert_eq!(aligned.sysv_registers(), Some((0, 1)));
        assert!(aligned.sysv_stack_align16());
        assert!(!mixed.sysv_stack_align16());
    }

    #[test]
    fn single_float_structs_are_recognized() {
        assert_eq!(
            layout(4, 4, &[(0, Scalar::F32)]).shape().single_float,
            Some(Float::F32)
        );
        assert_eq!(
            layout(8, 8, &[(0, Scalar::F64)]).shape().single_float,
            Some(Float::F64)
        );
        // Two floats, a float with padding, or a union with an integer are
        // not a single float.
        assert_eq!(
            layout(8, 4, &[(0, Scalar::F32), (4, Scalar::F32)])
                .shape()
                .single_float,
            None
        );
        assert_eq!(layout(8, 8, &[(0, Scalar::F32)]).shape().single_float, None);
        assert_eq!(
            layout(4, 4, &[(0, Scalar::F32), (0, Scalar::I32)])
                .shape()
                .single_float,
            None
        );
    }

    #[test]
    fn register_sizes_are_one_two_four_and_eight() {
        let sized = |size| {
            layout(size, 1, &[(0, Scalar::I8)])
                .shape()
                .is_register_sized()
        };
        assert!(sized(1) && sized(2) && sized(4) && sized(8));
        assert!(!sized(3) && !sized(5) && !sized(12) && !sized(16));
    }

    #[test]
    fn words_are_little_endian_and_zero_extended() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        assert_eq!(word64(&bytes, 0), 0x0807_0605_0403_0201);
        assert_eq!(word64(&bytes, 1), 0x0000_0000_000B_0A09);
        assert_eq!(word64(&bytes, 2), 0);
        assert_eq!(word32(&bytes, 2), 0x000B_0A09);
        assert_eq!(word32(&bytes, 3), 0);
    }

    #[test]
    fn sysv_register_returns_take_registers_by_class() {
        use Eightbyte::{Integer, Padding, Sse};
        let mut result = [0u8; 16];
        store_sysv(&mut result, [Sse, Integer], [0xAA, 0xBB], [0x11, 0x22]);
        assert_eq!(word64(&result, 0), 0x11);
        assert_eq!(word64(&result, 1), 0xAA);
        let mut result = [0u8; 16];
        store_sysv(&mut result, [Integer, Integer], [0xAA, 0xBB], [0x11, 0x22]);
        assert_eq!((word64(&result, 0), word64(&result, 1)), (0xAA, 0xBB));
        // A short struct takes only its own bytes.
        let mut result = [0u8; 12];
        store_sysv(
            &mut result,
            [Sse, Sse],
            [0, 0],
            [0x0807_0605_0403_0201, 0x1413_1211_100F_0E0D],
        );
        assert_eq!(result, [1, 2, 3, 4, 5, 6, 7, 8, 0x0D, 0x0E, 0x0F, 0x10]);
        let mut result = [0xFFu8; 4];
        store_sysv(&mut result, [Integer, Padding], [0x1234_5678, 0], [0, 0]);
        assert_eq!(result, 0x1234_5678u32.to_le_bytes());
    }

    #[test]
    fn rounding_is_to_the_next_multiple() {
        assert_eq!(round_up(0, 16), 0);
        assert_eq!(round_up(1, 16), 16);
        assert_eq!(round_up(16, 16), 16);
        assert_eq!(round_up(13, 4), 16);
    }
}
