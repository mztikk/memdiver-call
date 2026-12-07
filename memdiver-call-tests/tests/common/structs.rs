//! The fixture's struct-by-value and variadic functions: their layouts,
//! argument encodings, expected results and the checks every suite runs.
//!
//! The fixture's structs have the same layout on every target this
//! workspace calls (`x86_64` Linux and Windows, `x86` Windows): `int32_t`
//! fields at 4-byte, `double` and `int64_t` fields at 8-byte alignment.
#![allow(dead_code)]

use memdiver::Address;
use memdiver_call::{CallOptions, Float, RemoteCaller, Scalar, StructLayout, StructValue};

/// Addresses of the fixture's struct and variadic functions and data.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StructAddresses {
    /// `fixture_struct_mix`.
    pub(crate) mix: u64,
    /// `fixture_struct_spill`.
    pub(crate) spill: u64,
    /// `fixture_make_pair`.
    pub(crate) pair: u64,
    /// `fixture_make_triple`.
    pub(crate) triple: u64,
    /// `fixture_make_big`.
    pub(crate) big: u64,
    /// `fixture_make_mixed`.
    pub(crate) mixed: u64,
    /// `fixture_make_vec2`.
    pub(crate) vec2: u64,
    /// The C library's `sprintf` as the fixture links it.
    pub(crate) sprintf: u64,
    /// The 64-byte `sprintf` output buffer.
    pub(crate) text: u64,
    /// The `sprintf` format, `"%d|%.3f|%s|%.2f"`.
    pub(crate) format: u64,
    /// The string `"tail"`.
    pub(crate) tail: u64,
}

impl StructAddresses {
    /// Reads the addresses from a `READY` line through `number`, which
    /// returns the numeric value of one field.
    pub(crate) fn parse(number: impl Fn(&str) -> u64) -> Self {
        Self {
            mix: number("smix"),
            spill: number("sspill"),
            pair: number("spair"),
            triple: number("striple"),
            big: number("sbig"),
            mixed: number("smixed"),
            vec2: number("svec2"),
            sprintf: number("sprintf"),
            text: number("text"),
            format: number("format"),
            tail: number("tail"),
        }
    }
}

/// `struct Pair { int32_t a, b; }`.
pub(crate) fn pair_layout() -> StructLayout {
    StructLayout::new(8, 4, &[(0, Scalar::I32), (4, Scalar::I32)]).expect("pair layout")
}

/// `struct Vec2 { float x, y; }`.
pub(crate) fn vec2_layout() -> StructLayout {
    StructLayout::new(8, 4, &[(0, Scalar::F32), (4, Scalar::F32)]).expect("vec2 layout")
}

/// `struct Mixed { double d; int32_t i; }`.
pub(crate) fn mixed_layout() -> StructLayout {
    StructLayout::new(16, 8, &[(0, Scalar::F64), (8, Scalar::I32)]).expect("mixed layout")
}

/// `struct Triple { int32_t a, b, c; }`.
pub(crate) fn triple_layout() -> StructLayout {
    StructLayout::new(
        12,
        4,
        &[(0, Scalar::I32), (4, Scalar::I32), (8, Scalar::I32)],
    )
    .expect("triple layout")
}

/// `struct Big { int64_t v[5]; }`.
pub(crate) fn big_layout() -> StructLayout {
    let fields: Vec<(usize, Scalar)> = (0..5).map(|index| (index * 8, Scalar::I64)).collect();
    StructLayout::new(40, 8, &fields).expect("big layout")
}

/// The bytes of a `Pair`.
pub(crate) fn pair_bytes(a: i32, b: i32) -> Vec<u8> {
    [a.to_le_bytes(), b.to_le_bytes()].concat()
}

/// The bytes of a `Vec2`.
pub(crate) fn vec2_bytes(x: f32, y: f32) -> Vec<u8> {
    [x.to_le_bytes(), y.to_le_bytes()].concat()
}

/// The bytes of a `Mixed`, with zero padding.
pub(crate) fn mixed_bytes(d: f64, i: i32) -> Vec<u8> {
    [&d.to_le_bytes()[..], &i.to_le_bytes(), &[0; 4]].concat()
}

/// The bytes of a `Triple`.
pub(crate) fn triple_bytes(a: i32, b: i32, c: i32) -> Vec<u8> {
    [a.to_le_bytes(), b.to_le_bytes(), c.to_le_bytes()].concat()
}

/// The bytes of a `Big`.
pub(crate) fn big_bytes(v: [i64; 5]) -> Vec<u8> {
    v.iter().flat_map(|value| value.to_le_bytes()).collect()
}

/// A struct value of `layout` with `bytes`.
pub(crate) fn value(layout: StructLayout, bytes: &[u8]) -> StructValue {
    StructValue::new(layout, bytes).expect("struct value")
}

/// What `fixture_make_big(seed)` returns.
pub(crate) fn made_big(seed: i32) -> [i64; 5] {
    let mut v = [0i64; 5];
    for (index, value) in (0i64..).zip(v.iter_mut()) {
        *value = (i64::from(seed) + index) * 0x1_0000_0001;
    }
    v
}

/// Calls `fixture_struct_mix(1, {2, 3}, {4, 5}, {6, 7}, {8..12}, {13, 14,
/// 15})` and `fixture_struct_spill(1..5, {6, 7, 8})` with `options` as the
/// base options.
pub(crate) fn check_struct_arguments(
    caller: &RemoteCaller,
    addresses: &StructAddresses,
    options: &CallOptions,
) {
    let structs = [
        (1, value(pair_layout(), &pair_bytes(2, 3))),
        (2, value(vec2_layout(), &vec2_bytes(4.0, 5.0))),
        (3, value(mixed_layout(), &mixed_bytes(6.0, 7))),
        (4, value(big_layout(), &big_bytes([8, 9, 10, 11, 12]))),
        (5, value(triple_layout(), &triple_bytes(13, 14, 15))),
    ];
    let mix = caller
        .call(
            Address::new(addresses.mix),
            &[1, 0, 0, 0, 0, 0],
            &options.clone().with_struct_arguments(&structs),
        )
        .expect("struct_mix");
    let big = 8 * 19 + 9 * 21 + 10 * 23 + 11 * 25 + 12 * 27;
    let expected =
        1 + 2 * 3 + 3 * 5 + 4 * 7 + 5 * 11 + 6 * 13 + 7 * 17 + big + 13 * 29 + 14 * 31 + 15 * 37;
    assert_eq!(mix as i64, expected, "struct_mix");

    let spill = caller
        .call(
            Address::new(addresses.spill),
            &[1, 2, 3, 4, 5, 0],
            &options
                .clone()
                .with_struct_arguments(&[(5, value(triple_layout(), &triple_bytes(6, 7, 8)))]),
        )
        .expect("struct_spill");
    assert_eq!(spill as i64, 1 + 4 + 9 + 16 + 25 + 600 + 7000 + 80_000);
}

/// Calls each `fixture_make_*` function with `options` as the base options
/// and checks the struct it returns.
pub(crate) fn check_struct_returns(
    caller: &RemoteCaller,
    addresses: &StructAddresses,
    options: &CallOptions,
) {
    let pair = caller
        .call_struct(
            Address::new(addresses.pair),
            &[6, u64::from((-7i32) as u32)],
            &options.clone().with_struct_return(pair_layout()),
        )
        .expect("make_pair");
    assert_eq!(pair, pair_bytes(6, -42));

    let triple = caller
        .call_struct(
            Address::new(addresses.triple),
            &[3, 5],
            &options.clone().with_struct_return(triple_layout()),
        )
        .expect("make_triple");
    assert_eq!(triple, triple_bytes(3, 15, 75));

    let big = caller
        .call_struct(
            Address::new(addresses.big),
            &[9],
            &options.clone().with_struct_return(big_layout()),
        )
        .expect("make_big");
    assert_eq!(big, big_bytes(made_big(9)));

    let mixed = caller
        .call_struct(
            Address::new(addresses.mixed),
            &[1.25f64.to_bits(), 41],
            &options
                .clone()
                .with_float_arguments(&[(0, Float::F64)])
                .with_struct_return(mixed_layout()),
        )
        .expect("make_mixed");
    // The callee leaves the padding as it pleases; compare the fields.
    assert_eq!(mixed[..12], mixed_bytes(2.5, 42)[..12]);

    let vec2 = caller
        .call_struct(
            Address::new(addresses.vec2),
            &[u64::from(1.5f32.to_bits()), u64::from((-0.75f32).to_bits())],
            &options
                .clone()
                .with_float_arguments(&[(0, Float::F32), (1, Float::F32)])
                .with_struct_return(vec2_layout()),
        )
        .expect("make_vec2");
    assert_eq!(vec2, vec2_bytes(-0.75, 1.5));

    // A struct return needs call_struct, and call_struct a struct return.
    let refused = caller.call(
        Address::new(addresses.pair),
        &[1, 2],
        &options.clone().with_struct_return(pair_layout()),
    );
    assert!(
        matches!(refused, Err(memdiver_call::Error::Unsupported { .. })),
        "{refused:?}"
    );
    let refused = caller.call_struct(Address::new(addresses.pair), &[1, 2], options);
    assert!(
        matches!(refused, Err(memdiver_call::Error::Unsupported { .. })),
        "{refused:?}"
    );
}

/// Calls `sprintf(text, "%d|%.3f|%s|%.2f", -42, 2.625, "tail", 1.25)` with
/// `options` as the base options and reads the text back.
pub(crate) fn check_variadic(
    caller: &RemoteCaller,
    addresses: &StructAddresses,
    options: &CallOptions,
) {
    let written = caller
        .call(
            Address::new(addresses.sprintf),
            &[
                addresses.text,
                addresses.format,
                u64::from((-42i32) as u32),
                2.625f64.to_bits(),
                addresses.tail,
                1.25f64.to_bits(),
            ],
            &options
                .clone()
                .with_variadic(2)
                .with_float_arguments(&[(3, Float::F64), (5, Float::F64)]),
        )
        .expect("sprintf");
    let expected = b"-42|2.625|tail|1.25";
    assert_eq!(written as u32 as usize, expected.len(), "sprintf's count");
    let mut text = [0u8; 20];
    caller
        .process()
        .read(Address::new(addresses.text), &mut text)
        .expect("read the sprintf output");
    assert_eq!(&text[..expected.len()], expected);
    assert_eq!(text[expected.len()], 0, "terminated");

    // A float passed through `...` is a double.
    let refused = caller.call(
        Address::new(addresses.sprintf),
        &[addresses.text, addresses.format, 0, 0],
        &options
            .clone()
            .with_variadic(2)
            .with_float_arguments(&[(3, Float::F32)]),
    );
    assert!(
        matches!(
            refused,
            Err(memdiver_call::Error::InvalidArgument { index: 3, .. })
        ),
        "{refused:?}"
    );
}

/// Struct declarations that cannot be used are refused before the target is
/// touched.
pub(crate) fn check_struct_validation(
    caller: &RemoteCaller,
    addresses: &StructAddresses,
    options: &CallOptions,
) {
    let triple = value(triple_layout(), &triple_bytes(1, 2, 3));
    // The slot of a struct argument must be 0.
    let refused = caller.call(
        Address::new(addresses.spill),
        &[1, 2, 3, 4, 5, 9],
        &options
            .clone()
            .with_struct_arguments(&[(5, triple.clone())]),
    );
    assert!(
        matches!(
            refused,
            Err(memdiver_call::Error::InvalidArgument { index: 5, .. })
        ),
        "{refused:?}"
    );
    // An index past the arguments.
    let refused = caller.call(
        Address::new(addresses.spill),
        &[1, 2],
        &options
            .clone()
            .with_struct_arguments(&[(5, triple.clone())]),
    );
    assert!(
        matches!(
            refused,
            Err(memdiver_call::Error::InvalidArgument { index: 5, .. })
        ),
        "{refused:?}"
    );
    // An index declared both floating-point and a struct.
    let refused = caller.call(
        Address::new(addresses.spill),
        &[0],
        &options
            .clone()
            .with_float_arguments(&[(0, Float::F64)])
            .with_struct_arguments(&[(0, triple)]),
    );
    assert!(
        matches!(
            refused,
            Err(memdiver_call::Error::InvalidArgument { index: 0, .. })
        ),
        "{refused:?}"
    );
}
