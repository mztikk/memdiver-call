//! Microsoft x64 argument placement.
//!
//! Every argument takes one 64-bit position: positions 0-3 are `RCX`, `RDX`,
//! `R8` and `R9` (and `XMM0`-`XMM3` for a floating-point value), the rest are
//! stack slots above the 32-byte shadow space. A struct of 1, 2, 4 or 8 bytes
//! takes its position as an integer of that size, whatever its fields; any
//! other struct is copied by the caller to memory aligned to 16 bytes, and
//! the position holds the copy's address. A struct of 1, 2, 4 or 8 bytes is
//! returned in `RAX`; any other is written through a hidden pointer that
//! takes position 0, so the arguments move up by one, and the callee returns
//! that pointer in `RAX`.
//!
//! This is the C convention of free functions. MSVC returns a struct from a
//! C++ member function through a hidden pointer after `this` whatever its
//! size; such a call is made with an explicit pointer argument instead.

use crate::MAX_ARGUMENTS;
#[cfg(any(windows, test))]
use crate::structs::MAX_STRUCT_SIZE;
use crate::structs::{round_up, word64};
use crate::types::{Class, Classes, StructBytes};

/// Argument positions of a call: six arguments and the hidden pointer.
pub(crate) const MAX_POSITIONS: usize = MAX_ARGUMENTS + 1;

/// The largest copy area: six of the largest structs.
#[cfg(any(windows, test))]
pub(crate) const MAX_COPY_AREA: usize = MAX_ARGUMENTS * MAX_STRUCT_SIZE;

/// Alignment of each struct copy and of the copy area.
pub(crate) const COPY_ALIGN: usize = 16;

/// The resolved positions of one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Win64 {
    positions: [u64; MAX_POSITIONS],
    count: usize,
    /// Any argument is floating-point: `XMM0`-`XMM3` are loaded too.
    pub(crate) vectors: bool,
    /// Position 0 is the hidden pointer to the struct return buffer.
    pub(crate) hidden: bool,
    /// For each position that holds the address of a struct copy: the copy's
    /// offset in the copy area and the argument it copies.
    copies: [Option<(usize, usize)>; MAX_POSITIONS],
    copy_len: usize,
}

impl Win64 {
    /// Places at most [`MAX_ARGUMENTS`] `values` by their `classes`;
    /// `structs` holds the bytes of every struct argument.
    ///
    /// A copied struct's position and a hidden pointer are 0 until
    /// [`Win64::bind`] gives them their addresses.
    pub(crate) fn place(values: &[u64], classes: &Classes, structs: &StructBytes<'_>) -> Self {
        let mut layout = Self {
            positions: [0; MAX_POSITIONS],
            count: 0,
            vectors: classes.has_float(values.len()),
            hidden: false,
            copies: [None; MAX_POSITIONS],
            copy_len: 0,
        };
        if classes
            .struct_result()
            .is_some_and(|shape| !shape.is_register_sized())
        {
            layout.hidden = true;
            layout.count = 1;
        }
        for (index, value) in values.iter().take(MAX_ARGUMENTS).enumerate() {
            let position = layout.count;
            let word = match classes.class(index) {
                Class::Struct(shape) if shape.is_register_sized() => {
                    word64(structs.get(index).copied().unwrap_or(&[]), 0)
                }
                Class::Struct(shape) => {
                    if let Some(copy) = layout.copies.get_mut(position) {
                        *copy = Some((layout.copy_len, index));
                    }
                    layout.copy_len += round_up(shape.size, COPY_ALIGN);
                    0
                }
                Class::Integer | Class::Wide | Class::F32 | Class::F64 => *value,
            };
            if let Some(slot) = layout.positions.get_mut(position) {
                *slot = word;
                layout.count += 1;
            }
        }
        layout
    }

    /// The positions in order: `RCX`, `RDX`, `R8`, `R9`, then the stack
    /// slots.
    pub(crate) fn positions(&self) -> &[u64] {
        self.positions.get(..self.count).unwrap_or(&[])
    }

    /// Bytes of the copy area, a multiple of 16; 0 without copied structs.
    pub(crate) fn copy_len(&self) -> usize {
        self.copy_len
    }

    /// Writes every struct copy into `area`, the copy area, which is at
    /// least [`Win64::copy_len`] bytes long.
    pub(crate) fn write_copies(&self, structs: &StructBytes<'_>, area: &mut [u8]) {
        for (offset, index) in self.copies.iter().flatten() {
            let bytes = structs.get(*index).copied().unwrap_or(&[]);
            if let Some(target) = area.get_mut(*offset..offset + bytes.len()) {
                target.copy_from_slice(bytes);
            }
        }
    }

    /// Points each copied struct's position into the copy area at `copies`,
    /// aligned to 16, and the hidden pointer at `result`.
    pub(crate) fn bind(&mut self, copies: u64, result: u64) {
        for (position, copy) in self.copies.iter().enumerate() {
            if let Some((offset, _)) = copy
                && let Some(slot) = self.positions.get_mut(position)
            {
                *slot = copies.wrapping_add(*offset as u64);
            }
        }
        if self.hidden
            && let Some(slot) = self.positions.first_mut()
        {
            *slot = result;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structs::{Scalar, Shape, StructLayout};
    use crate::types::{Float, NO_STRUCTS};

    fn shape(size: usize, align: usize, fields: &[(usize, Scalar)]) -> Shape {
        StructLayout::new(size, align, fields)
            .expect("valid layout")
            .shape()
    }

    /// Places `values` with `structs` declared and an optional struct return.
    fn place(values: &[u64], structs: &[(usize, Shape, &[u8])], result: Option<Shape>) -> Win64 {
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
        Win64::place(values, &classes, &bytes)
    }

    #[test]
    fn scalars_keep_their_positions() {
        let classes = Classes::default()
            .with_floats(3, &[(1, Float::F64)])
            .expect("floats");
        let layout = Win64::place(&[1, 2, 3], &classes, &NO_STRUCTS);
        assert_eq!(layout.positions(), [1, 2, 3]);
        assert!(layout.vectors);
        assert!(!layout.hidden);
        assert_eq!(layout.copy_len(), 0);
        let integers = Win64::place(&[1, 2], &Classes::default(), &NO_STRUCTS);
        assert!(!integers.vectors);
    }

    #[test]
    fn register_sized_structs_travel_as_integers() {
        // f(int x, struct S3 s, struct S12 t, struct FF f, int y) from GCC's
        // output: S3 and S12 by pointer, FF (two floats) in R9 as an integer.
        let s3 = shape(3, 1, &[(0, Scalar::I8), (1, Scalar::I8), (2, Scalar::I8)]);
        let s12 = shape(
            12,
            4,
            &[(0, Scalar::I32), (4, Scalar::I32), (8, Scalar::I32)],
        );
        let ff = shape(8, 4, &[(0, Scalar::F32), (4, Scalar::F32)]);
        let one = shape(1, 1, &[(0, Scalar::I8)]);
        let ff_bytes = [1.5f32.to_le_bytes(), 2.5f32.to_le_bytes()].concat();
        let t: Vec<u8> = (1..=12).collect();
        let mut layout = place(
            &[7, 0, 0, 0, 9, 0],
            &[
                (1, s3, &[0xA, 0xB, 0xC]),
                (2, s12, &t),
                (3, ff, &ff_bytes),
                (5, one, &[0xEE]),
            ],
            None,
        );
        assert_eq!(layout.positions(), [7, 0, 0, word64(&ff_bytes, 0), 9, 0xEE]);
        assert_eq!(layout.copy_len(), 32);
        layout.bind(0x1000, 0);
        assert_eq!(layout.positions()[1..3], [0x1000, 0x1010]);
        let mut area = [0u8; 32];
        layout.write_copies(
            &struct_bytes_for(&[(1, &[0xA, 0xB, 0xC]), (2, &t)]),
            &mut area,
        );
        assert_eq!(area[..3], [0xA, 0xB, 0xC]);
        assert_eq!(area[16..28], t[..]);
        assert!(
            !layout.vectors,
            "struct fields do not load vector registers"
        );
    }

    fn struct_bytes_for<'a>(structs: &[(usize, &'a [u8])]) -> StructBytes<'a> {
        let mut bytes = NO_STRUCTS;
        for (index, value) in structs {
            bytes[*index] = value;
        }
        bytes
    }

    #[test]
    fn a_memory_return_takes_position_zero() {
        let twelve = shape(12, 4, &[(0, Scalar::I32)]);
        let mut layout = place(&[1, 2, 3, 4, 5, 6], &[], Some(twelve));
        assert!(layout.hidden);
        assert_eq!(layout.positions(), [0, 1, 2, 3, 4, 5, 6]);
        layout.bind(0, 0x2000);
        assert_eq!(layout.positions()[0], 0x2000);
        // A register-sized return keeps the arguments in place.
        let pair = shape(8, 4, &[(0, Scalar::F32), (4, Scalar::F32)]);
        let layout = place(&[1], &[], Some(pair));
        assert!(!layout.hidden);
        assert_eq!(layout.positions(), [1]);
    }

    #[test]
    fn copies_after_a_hidden_pointer_keep_their_shifted_positions() {
        let large = shape(MAX_STRUCT_SIZE, 16, &[(0, Scalar::I64)]);
        let bytes = [0x77u8; MAX_STRUCT_SIZE];
        let structs: Vec<(usize, Shape, &[u8])> = (0..MAX_ARGUMENTS)
            .map(|index| (index, large, &bytes[..]))
            .collect();
        let mut layout = place(&[0; MAX_ARGUMENTS], &structs, Some(large));
        assert_eq!(layout.copy_len(), MAX_COPY_AREA);
        layout.bind(0x10_0000, 0x20_0000);
        let positions = layout.positions();
        assert_eq!(positions.len(), MAX_POSITIONS);
        assert_eq!(positions[0], 0x20_0000);
        for (index, position) in positions[1..].iter().enumerate() {
            assert_eq!(*position, 0x10_0000 + (index * MAX_STRUCT_SIZE) as u64);
        }
    }
}
