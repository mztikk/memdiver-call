//! End-to-end tests of in-process calls through the public API.
//!
//! Each test calls Rust functions of the matching convention in this test
//! process. The Linux host runs the SysV AMD64 cases natively; `just
//! wine-test` runs the Microsoft x64 and the four `x86` conventions under
//! Wine.

use memdiver_call::local::{LocalError, LocalFunction};
use memdiver_call::{Address, CallAbi, Error, Float};

/// A value that only survives a call when every bit is passed through.
const WIDE: u64 = 0x1122_3344_5566_7788;

/// Arguments of `fmix(1.5, 2, 0.25, 3, 8.0, -0.5)` as slot bits.
const FMIX_ARGUMENTS: [u64; 6] = [
    0x3FF8_0000_0000_0000, // 1.5
    2,
    0x3E80_0000, // 0.25f32
    3,
    0x4020_0000_0000_0000, // 8.0
    0xBF00_0000,           // -0.5f32
];

/// The floating-point declarations of `fmix`.
const FMIX_FLOATS: [(usize, Float); 4] = [
    (0, Float::F64),
    (2, Float::F32),
    (4, Float::F64),
    (5, Float::F32),
];

/// What `fmix` returns for [`FMIX_ARGUMENTS`]. Each argument has its own
/// weight, so a misplaced one changes the result.
const FMIX_RESULT: f64 = 36.75;

/// Returns the address of a function item.
macro_rules! address {
    ($function:expr) => {
        Address::new($function as usize as u64)
    };
}

/// Prepares `$function` with `N` arguments under `$abi`.
macro_rules! prepare {
    ($n:literal, $function:expr, $abi:expr) => {
        LocalFunction::<$n>::new(address!($function), $abi).expect("prepare")
    };
}

#[test]
fn refusals_convert_into_the_crate_error() {
    let refused = LocalFunction::<0>::new(Address::new(0), CallAbi::Auto).map_err(Error::from);
    assert!(matches!(
        refused,
        Err(Error::InvalidAddress { address, .. }) if address.is_null()
    ));

    static DATA: u64 = 7;
    let data =
        LocalFunction::<0>::new(Address::new(&raw const DATA as usize as u64), CallAbi::Auto);
    assert!(matches!(data, Err(LocalError::InvalidAddress { .. })));
}

#[test]
fn the_float_constants_are_the_bits_they_name() {
    assert_eq!(FMIX_ARGUMENTS[0], 1.5f64.to_bits());
    assert_eq!(FMIX_ARGUMENTS[2], u64::from(0.25f32.to_bits()));
    assert_eq!(FMIX_ARGUMENTS[4], 8.0f64.to_bits());
    assert_eq!(FMIX_ARGUMENTS[5], u64::from((-0.5f32).to_bits()));
}

#[test]
fn bad_float_declarations_are_refused_when_prepared() {
    extern "C" fn nothing() {}
    let function = LocalFunction::<2>::new(address!(nothing as extern "C" fn()), CallAbi::Auto)
        .expect("prepare");
    assert!(matches!(
        function.with_float_arguments(&[(2, Float::F32)]),
        Err(LocalError::InvalidArgument { index: 2, .. })
    ));
    assert!(matches!(
        function.with_float_arguments(&[(1, Float::F32), (1, Float::F64)]),
        Err(LocalError::InvalidArgument { index: 1, .. })
    ));
}

/// `struct Triple { int32_t a, b, c; }`: by pointer to a copy and through a
/// hidden pointer on Windows, in two integer registers on Linux.
#[repr(C)]
#[derive(Clone, Copy)]
struct Triple {
    a: i32,
    b: i32,
    c: i32,
}

/// `struct Big { int64_t v[5]; }`: in memory everywhere.
#[repr(C)]
#[derive(Clone, Copy)]
struct Big {
    v: [i64; 5],
}

/// The layout of [`Triple`].
fn triple_layout() -> memdiver_call::StructLayout {
    use memdiver_call::Scalar;
    memdiver_call::StructLayout::new(
        12,
        4,
        &[(0, Scalar::I32), (4, Scalar::I32), (8, Scalar::I32)],
    )
    .expect("layout")
}

/// The layout of [`Big`].
fn big_layout() -> memdiver_call::StructLayout {
    let fields: Vec<(usize, memdiver_call::Scalar)> = (0..5)
        .map(|index| (index * 8, memdiver_call::Scalar::I64))
        .collect();
    memdiver_call::StructLayout::new(40, 8, &fields).expect("layout")
}

/// The bytes of a `Big`.
fn big_bytes(v: [i64; 5]) -> Vec<u8> {
    v.iter().flat_map(|value| value.to_le_bytes()).collect()
}

extern "C" fn struct_sum(weight: i32, triple: Triple, big: Big) -> i64 {
    i64::from(weight)
        + i64::from(triple.a) * 10
        + i64::from(triple.b) * 100
        + i64::from(triple.c) * 1000
        + big.v.iter().sum::<i64>() * 10_000
}

extern "C" fn struct_make(triple: Triple, scale: i32) -> Big {
    Big {
        v: [
            i64::from(triple.a),
            i64::from(triple.b),
            i64::from(triple.c),
            i64::from(scale),
            (i64::from(triple.a) * i64::from(scale)) << 33,
        ],
    }
}

#[test]
fn structs_pass_and_return_by_value() -> Result<(), Error> {
    let sum = LocalFunction::<3>::new(
        address!(struct_sum as extern "C" fn(i32, Triple, Big) -> i64),
        CallAbi::Auto,
    )?
    .with_struct_arguments(&[(1, &triple_layout()), (2, &big_layout())])?;
    let triple = Triple { a: 1, b: 2, c: 3 };
    let big = Big { v: [1, 2, 3, 4, 5] };
    // SAFETY: the declarations match `struct_sum`; the struct slots hold
    // the addresses of live values of the declared layouts.
    let raw = unsafe {
        sum.call([
            7,
            &raw const triple as usize as u64,
            &raw const big as usize as u64,
        ])
    }?;
    assert_eq!(raw as i64, 7 + 10 + 200 + 3000 + 150_000);

    let make = LocalFunction::<2>::new(
        address!(struct_make as extern "C" fn(Triple, i32) -> Big),
        CallAbi::Auto,
    )?
    .with_struct_arguments(&[(0, &triple_layout())])?
    .with_struct_return(&big_layout())?;
    let mut result = [0u8; 40];
    // SAFETY: as above, with a `Big` returned.
    unsafe { make.call_struct([&raw const triple as usize as u64, 6], &mut result) }?;
    assert_eq!(result[..], big_bytes([1, 2, 3, 6, 6 << 33])[..]);
    Ok(())
}

#[test]
fn variadic_functions_receive_integers_doubles_and_pointers() -> Result<(), Error> {
    unsafe extern "C" {
        fn sprintf(buffer: *mut u8, format: *const u8, ...) -> i32;
    }
    let function = LocalFunction::<6>::new(
        address!(sprintf as unsafe extern "C" fn(*mut u8, *const u8, ...) -> i32),
        CallAbi::Auto,
    )?
    .with_variadic(2)?
    .with_float_arguments(&[(3, Float::F64), (5, Float::F64)])?;
    let mut buffer = [0u8; 32];
    let format = c"%d|%.3f|%s|%.2f";
    // SAFETY: `sprintf` is variadic after two named parameters; the format
    // consumes an int, a double, a string and a double, and the buffer holds
    // the output.
    let written = unsafe {
        function.call([
            buffer.as_mut_ptr() as usize as u64,
            format.as_ptr() as usize as u64,
            u64::from(7u32),
            0.5f64.to_bits(),
            c"x".as_ptr() as usize as u64,
            (-3.25f64).to_bits(),
        ])
    }?;
    let expected = b"7|0.500|x|-3.25";
    assert_eq!(written as u32 as usize, expected.len());
    assert_eq!(&buffer[..expected.len()], expected);
    Ok(())
}

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use super::*;

    extern "C" fn none() -> u64 {
        WIDE
    }

    extern "C" fn mix(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 {
        a.wrapping_add(b.wrapping_mul(2))
            .wrapping_add(c.wrapping_mul(3))
            .wrapping_add(d.wrapping_mul(4))
            .wrapping_add(e.wrapping_mul(5))
            .wrapping_add(f.wrapping_mul(6))
    }

    /// Returns its fifth and sixth arguments, the ones the Microsoft x64
    /// convention passes on the stack above the shadow space.
    extern "C" fn stack_pair(_: u64, _: u64, _: u64, _: u64, e: u64, f: u64) -> u64 {
        e ^ f.rotate_left(32)
    }

    extern "C" fn store(pointer: *mut u64, value: u64) {
        // SAFETY: the test passes the address of a live local `u64`.
        unsafe { pointer.write(value) };
    }

    extern "C" fn fmix(a: f64, b: u64, c: f32, d: u64, e: f64, f: f32) -> f64 {
        a * 2.0 + b as f64 - f64::from(c) * 3.0 + d as f64 * 10.0 + e / 4.0 - f64::from(f)
    }

    extern "C" fn fhalf(value: f32) -> f32 {
        value * 0.5
    }

    /// Six `double`s: SysV passes them in `XMM0`-`XMM5`, Microsoft x64 the
    /// last two on the stack.
    extern "C" fn doubles(a: f64, b: f64, c: f64, d: f64, e: f64, f: f64) -> f64 {
        a + b * 10.0 + c * 100.0 + d * 1000.0 + e * 10_000.0 + f * 100_000.0
    }

    /// An `f32` result next to an integer argument.
    extern "C" fn scale(value: u64, factor: f32) -> f32 {
        value as f32 * factor
    }

    #[test]
    fn floating_point_arguments_and_returns_use_the_vector_registers() -> Result<(), Error> {
        let function = prepare!(
            6,
            fmix as extern "C" fn(f64, u64, f32, u64, f64, f32) -> f64,
            CallAbi::Auto
        )
        .with_float_arguments(&FMIX_FLOATS)?
        .with_float_return(Float::F64);
        // SAFETY: the declarations match `fmix`.
        let result = unsafe { function.call(FMIX_ARGUMENTS) }?;
        assert_eq!(f64::from_bits(result), FMIX_RESULT);

        let function = prepare!(1, fhalf as extern "C" fn(f32) -> f32, CallAbi::Auto)
            .with_float_arguments(&[(0, Float::F32)])?
            .with_float_return(Float::F32);
        // SAFETY: the declarations match `fhalf`.
        let result = unsafe { function.call([u64::from(5.0f32.to_bits())]) }?;
        assert_eq!(result >> 32, 0, "an f32 result has only its low 32 bits");
        assert_eq!(f32::from_bits(result as u32), 2.5);

        let all = [
            (0, Float::F64),
            (1, Float::F64),
            (2, Float::F64),
            (3, Float::F64),
            (4, Float::F64),
            (5, Float::F64),
        ];
        let function = prepare!(
            6,
            doubles as extern "C" fn(f64, f64, f64, f64, f64, f64) -> f64,
            CallAbi::Auto
        )
        .with_float_arguments(&all)?
        .with_float_return(Float::F64);
        let values = [1.0f64, 2.0, 3.0, 4.0, 5.0, 6.0].map(f64::to_bits);
        // SAFETY: the declarations match `doubles`.
        let result = unsafe { function.call(values) }?;
        assert_eq!(f64::from_bits(result), 654_321.0);

        let function = prepare!(2, scale as extern "C" fn(u64, f32) -> f32, CallAbi::Auto)
            .with_float_arguments(&[(1, Float::F32)])?
            .with_float_return(Float::F32);
        // SAFETY: the declarations match `scale`.
        let result = unsafe { function.call([3, u64::from(1.5f32.to_bits())]) }?;
        assert_eq!(f32::from_bits(result as u32), 4.5);
        Ok(())
    }

    #[test]
    fn an_f32_wider_than_32_bits_is_refused_before_the_call() -> Result<(), Error> {
        let function = prepare!(1, fhalf as extern "C" fn(f32) -> f32, CallAbi::Auto)
            .with_float_arguments(&[(0, Float::F32)])?
            .with_float_return(Float::F32);
        // SAFETY: the call is refused before it is made.
        let refused = unsafe { function.call([1 << 32]) };
        assert!(matches!(
            refused.map_err(Error::from),
            Err(Error::InvalidArgument { index: 0, .. })
        ));
        Ok(())
    }

    #[test]
    fn calls_with_zero_to_six_arguments() -> Result<(), Error> {
        let function = prepare!(0, none as extern "C" fn() -> u64, CallAbi::Auto);
        // SAFETY: `none` takes no arguments and returns a `u64`.
        assert_eq!(unsafe { function.call([]) }?, WIDE);

        let function = prepare!(
            6,
            mix as extern "C" fn(u64, u64, u64, u64, u64, u64) -> u64,
            CallAbi::Auto
        );
        // SAFETY: `mix` takes six integers and returns a `u64`.
        assert_eq!(unsafe { function.call([1, 2, 3, 4, 5, 6]) }?, 91);

        let function = prepare!(
            6,
            stack_pair as extern "C" fn(u64, u64, u64, u64, u64, u64) -> u64,
            CallAbi::Auto
        );
        // SAFETY: `stack_pair` takes six integers and returns a `u64`.
        let result = unsafe { function.call([0, 0, 0, 0, WIDE, 0xA5A5_0000_0000_5A5A]) }?;
        assert_eq!(result, WIDE ^ 0xA5A5_0000_0000_5A5Au64.rotate_left(32));
        Ok(())
    }

    #[test]
    fn pointer_arguments_reach_the_callee() -> Result<(), Error> {
        let mut target = 0u64;
        let function = prepare!(2, store as extern "C" fn(*mut u64, u64), CallAbi::Auto);
        // SAFETY: `store` writes one `u64` to a live local.
        unsafe { function.call([&raw mut target as usize as u64, WIDE]) }?;
        assert_eq!(target, WIDE);
        Ok(())
    }

    #[test]
    fn repeated_calls_keep_the_stack_balanced() -> Result<(), Error> {
        let function = prepare!(
            6,
            mix as extern "C" fn(u64, u64, u64, u64, u64, u64) -> u64,
            CallAbi::Auto
        );
        for round in 0..10_000u64 {
            // SAFETY: `mix` takes six integers and returns a `u64`.
            let result = unsafe { function.call([round, 0, 0, 0, 0, 1]) }?;
            assert_eq!(result, round + 6);
        }
        Ok(())
    }

    #[test]
    fn only_the_platform_convention_applies() {
        let target = address!(none as extern "C" fn() -> u64);
        for abi in [
            CallAbi::Cdecl,
            CallAbi::Stdcall,
            CallAbi::Thiscall,
            CallAbi::Fastcall,
        ] {
            assert!(matches!(
                LocalFunction::<0>::new(target, abi).map_err(Error::from),
                Err(Error::Unsupported { .. })
            ));
        }
        let function = LocalFunction::<1>::new(target, CallAbi::Auto).expect("prepare");
        assert!(matches!(
            function.with_wide_arguments(&[0]),
            Err(LocalError::Unsupported { .. })
        ));
    }
}

#[cfg(target_arch = "x86")]
mod x86 {
    use super::*;

    extern "cdecl" fn cdecl_mix(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32) -> u32 {
        a.wrapping_add(b.wrapping_mul(2))
            .wrapping_add(c.wrapping_mul(3))
            .wrapping_add(d.wrapping_mul(4))
            .wrapping_add(e.wrapping_mul(5))
            .wrapping_add(f.wrapping_mul(6))
    }

    extern "cdecl" fn cdecl_wide() -> u64 {
        WIDE
    }

    extern "stdcall" fn stdcall_sub(a: u32, b: u32, c: u32) -> u32 {
        a.wrapping_sub(b).wrapping_sub(c)
    }

    /// A `uint64` between two 32-bit arguments, as two stack slots.
    extern "stdcall" fn stdcall_wide(low: u32, value: u64, high: u32) -> u64 {
        value ^ (u64::from(high) << 32 | u64::from(low))
    }

    #[repr(C)]
    struct Counter {
        value: u32,
    }

    extern "thiscall" fn thiscall_add(this: *mut Counter, a: u32, b: u32, c: u32) -> u32 {
        // SAFETY: the test passes a live `Counter`.
        let counter = unsafe { &mut *this };
        counter.value = counter
            .value
            .wrapping_add(a)
            .wrapping_add(b)
            .wrapping_add(c);
        counter.value
    }

    extern "thiscall" fn thiscall_wide(this: *mut Counter, value: u64) -> u64 {
        // SAFETY: the test passes a live `Counter`.
        let counter = unsafe { &*this };
        value.wrapping_add(u64::from(counter.value))
    }

    extern "fastcall" fn fastcall_mix(a: u32, b: u32, c: u32, d: u32) -> u32 {
        a.wrapping_mul(1000)
            .wrapping_add(b.wrapping_mul(100))
            .wrapping_add(c.wrapping_mul(10))
            .wrapping_add(d)
    }

    extern "cdecl" fn cdecl_fmix(a: f64, b: u32, c: f32, d: u32, e: f64, f: f32) -> f64 {
        a * 2.0 + f64::from(b) - f64::from(c) * 3.0 + f64::from(d) * 10.0 + e / 4.0 - f64::from(f)
    }

    extern "cdecl" fn cdecl_fhalf(value: f32) -> f32 {
        value * 0.5
    }

    /// `ECX` and `EDX` take `b` and `d`: `fastcall` skips floating-point
    /// arguments when it assigns its registers.
    extern "fastcall" fn fastcall_float(a: f32, b: u32, c: f64, d: u32) -> f64 {
        f64::from(a) * 2.0 + f64::from(b) * 10.0 + c * 100.0 + f64::from(d) * 1000.0
    }

    extern "thiscall" fn thiscall_float(this: *mut Counter, factor: f32) -> f32 {
        // SAFETY: the test passes a live `Counter`.
        let counter = unsafe { &*this };
        counter.value as f32 * factor
    }

    extern "stdcall" fn stdcall_float(a: f64, b: f32) -> f64 {
        a - f64::from(b)
    }

    #[test]
    fn cdecl_passes_six_arguments_and_returns_edx_eax() -> Result<(), Error> {
        let function = prepare!(
            6,
            cdecl_mix as extern "cdecl" fn(u32, u32, u32, u32, u32, u32) -> u32,
            CallAbi::Auto
        );
        // SAFETY: `cdecl_mix` takes six 32-bit integers.
        assert_eq!(unsafe { function.call([1, 2, 3, 4, 5, 6]) }? as u32, 91);

        let function = prepare!(0, cdecl_wide as extern "cdecl" fn() -> u64, CallAbi::Cdecl);
        // SAFETY: `cdecl_wide` takes nothing and returns a `u64` in EDX:EAX.
        assert_eq!(unsafe { function.call([]) }?, WIDE);
        Ok(())
    }

    #[test]
    fn stdcall_cleanup_by_the_callee_keeps_the_stack_balanced() -> Result<(), Error> {
        let function = prepare!(
            3,
            stdcall_sub as extern "stdcall" fn(u32, u32, u32) -> u32,
            CallAbi::Stdcall
        );
        for round in 0..10_000u64 {
            // SAFETY: `stdcall_sub` takes three 32-bit integers.
            let result = unsafe { function.call([round + 100, 60, 40]) }?;
            assert_eq!(result as u32, round as u32);
        }
        Ok(())
    }

    #[test]
    fn wide_stack_arguments_use_two_slots() -> Result<(), Error> {
        let function = prepare!(
            3,
            stdcall_wide as extern "stdcall" fn(u32, u64, u32) -> u64,
            CallAbi::Stdcall
        )
        .with_wide_arguments(&[1])?;
        // SAFETY: argument 1 is the declared `uint64`.
        let result = unsafe { function.call([0x5566_7788, WIDE, 0x1122_3344]) }?;
        assert_eq!(result, 0);

        let mut counter = Counter { value: 5 };
        let function = prepare!(
            2,
            thiscall_wide as extern "thiscall" fn(*mut Counter, u64) -> u64,
            CallAbi::Thiscall
        )
        .with_wide_arguments(&[1])?;
        // SAFETY: `this` is a live `Counter`; argument 1 is the `uint64`.
        let result = unsafe { function.call([&raw mut counter as usize as u64, WIDE]) }?;
        assert_eq!(result, WIDE + 5);
        Ok(())
    }

    #[test]
    fn thiscall_passes_this_in_ecx() -> Result<(), Error> {
        let mut counter = Counter { value: 1 };
        let function = prepare!(
            4,
            thiscall_add as extern "thiscall" fn(*mut Counter, u32, u32, u32) -> u32,
            CallAbi::Thiscall
        );
        let this = &raw mut counter as usize as u64;
        // SAFETY: `this` is a live `Counter` and three integers follow.
        assert_eq!(unsafe { function.call([this, 10, 20, 30]) }? as u32, 61);
        // SAFETY: as above.
        assert_eq!(unsafe { function.call([this, 1, 1, 1]) }? as u32, 64);
        assert_eq!(counter.value, 64);
        Ok(())
    }

    #[test]
    fn fastcall_passes_two_registers_then_the_stack() -> Result<(), Error> {
        let function = prepare!(
            4,
            fastcall_mix as extern "fastcall" fn(u32, u32, u32, u32) -> u32,
            CallAbi::Fastcall
        );
        // SAFETY: `fastcall_mix` takes four 32-bit integers.
        assert_eq!(unsafe { function.call([1, 2, 3, 4]) }? as u32, 1234);
        Ok(())
    }

    #[test]
    fn a_value_wider_than_its_slot_is_refused_before_the_call() {
        let mut counter = Counter { value: 0 };
        let function = prepare!(
            4,
            thiscall_add as extern "thiscall" fn(*mut Counter, u32, u32, u32) -> u32,
            CallAbi::Thiscall
        );
        // SAFETY: the call is refused before it is made.
        let refused = unsafe { function.call([&raw mut counter as usize as u64, 1, 1 << 32, 1]) };
        assert!(matches!(
            refused.map_err(Error::from),
            Err(Error::InvalidArgument { index: 2, .. })
        ));
        assert_eq!(counter.value, 0, "a refused call must not run");
    }

    #[test]
    fn an_empty_declaration_replaces_an_earlier_one() -> Result<(), Error> {
        let function = prepare!(
            3,
            stdcall_wide as extern "stdcall" fn(u32, u64, u32) -> u64,
            CallAbi::Stdcall
        )
        .with_wide_arguments(&[1])?
        .with_wide_arguments(&[])?;
        // SAFETY: the call is refused before it is made: argument 1 is a
        // 32-bit slot again and cannot hold this value.
        let refused = unsafe { function.call([0, WIDE, 0]) };
        assert!(matches!(
            refused.map_err(Error::from),
            Err(Error::InvalidArgument { index: 1, .. })
        ));
        Ok(())
    }

    #[test]
    fn floating_point_arguments_are_stack_slots_and_the_result_comes_from_st0() -> Result<(), Error>
    {
        let function = prepare!(
            6,
            cdecl_fmix as extern "cdecl" fn(f64, u32, f32, u32, f64, f32) -> f64,
            CallAbi::Cdecl
        )
        .with_float_arguments(&FMIX_FLOATS)?
        .with_float_return(Float::F64);
        // SAFETY: the declarations match `cdecl_fmix`.
        let result = unsafe { function.call(FMIX_ARGUMENTS) }?;
        assert_eq!(f64::from_bits(result), FMIX_RESULT);

        let function = prepare!(
            4,
            fastcall_float as extern "fastcall" fn(f32, u32, f64, u32) -> f64,
            CallAbi::Fastcall
        )
        .with_float_arguments(&[(0, Float::F32), (2, Float::F64)])?
        .with_float_return(Float::F64);
        let arguments = [u64::from(0.5f32.to_bits()), 3, 0.25f64.to_bits(), 7];
        // SAFETY: the declarations match `fastcall_float`.
        let result = unsafe { function.call(arguments) }?;
        assert_eq!(f64::from_bits(result), 7056.0);

        let mut counter = Counter { value: 6 };
        let function = prepare!(
            2,
            thiscall_float as extern "thiscall" fn(*mut Counter, f32) -> f32,
            CallAbi::Thiscall
        )
        .with_float_arguments(&[(1, Float::F32)])?
        .with_float_return(Float::F32);
        let this = &raw mut counter as usize as u64;
        // SAFETY: `this` is a live `Counter`; the declarations match.
        let result = unsafe { function.call([this, u64::from(1.5f32.to_bits())]) }?;
        assert_eq!(result >> 32, 0, "an f32 result has only its low 32 bits");
        assert_eq!(f32::from_bits(result as u32), 9.0);
        Ok(())
    }

    #[test]
    fn repeated_float_returns_keep_the_x87_stack_balanced() -> Result<(), Error> {
        // A result left on the x87 stack would overflow it after eight calls
        // and turn every later result into a NaN.
        let function = prepare!(
            2,
            stdcall_float as extern "stdcall" fn(f64, f32) -> f64,
            CallAbi::Stdcall
        )
        .with_float_arguments(&[(0, Float::F64), (1, Float::F32)])?
        .with_float_return(Float::F64);
        let halve = prepare!(
            1,
            cdecl_fhalf as extern "cdecl" fn(f32) -> f32,
            CallAbi::Auto
        )
        .with_float_arguments(&[(0, Float::F32)])?
        .with_float_return(Float::F32);
        for round in 0..1_000u32 {
            let value = f64::from(round) + 0.5;
            // SAFETY: the declarations match `stdcall_float`.
            let result = unsafe { function.call([value.to_bits(), u64::from(0.5f32.to_bits())]) }?;
            assert_eq!(f64::from_bits(result), f64::from(round));
            // SAFETY: the declarations match `cdecl_fhalf`.
            let half = unsafe { halve.call([u64::from((round as f32).to_bits())]) }?;
            assert_eq!(f32::from_bits(half as u32), round as f32 * 0.5);
        }
        Ok(())
    }

    extern "stdcall" fn stdcall_struct(triple: Triple, scale: u32) -> Big {
        Big {
            v: [
                i64::from(triple.a),
                i64::from(triple.b),
                i64::from(triple.c),
                i64::from(scale),
                -1,
            ],
        }
    }

    #[test]
    fn stdcall_pops_struct_arguments_and_the_hidden_pointer() -> Result<(), Error> {
        let function = LocalFunction::<2>::new(
            address!(stdcall_struct as extern "stdcall" fn(Triple, u32) -> Big),
            CallAbi::Stdcall,
        )?
        .with_struct_arguments(&[(0, &triple_layout())])?
        .with_struct_return(&big_layout())?;
        let triple = Triple { a: 4, b: 5, c: 6 };
        let mut result = [0u8; 40];
        for _ in 0..3 {
            // SAFETY: the declarations match `stdcall_struct`.
            unsafe { function.call_struct([&raw const triple as usize as u64, 9], &mut result) }?;
            assert_eq!(result[..], big_bytes([4, 5, 6, 9, -1])[..]);
        }
        Ok(())
    }

    #[test]
    fn struct_conventions_the_compilers_disagree_on_are_refused() {
        extern "fastcall" fn fast(_: u32, _: u32) {}
        let fastcall = prepare!(2, fast as extern "fastcall" fn(u32, u32), CallAbi::Fastcall);
        assert!(matches!(
            fastcall.with_struct_arguments(&[(1, &triple_layout())]),
            Err(LocalError::Unsupported { .. })
        ));
        assert!(matches!(
            fastcall.with_struct_return(&triple_layout()),
            Err(LocalError::Unsupported { .. })
        ));
        assert!(matches!(
            fastcall.with_variadic(1),
            Err(LocalError::Unsupported { .. })
        ));
    }

    #[test]
    fn floating_point_register_arguments_are_refused() {
        let function = prepare!(
            2,
            thiscall_float as extern "thiscall" fn(*mut Counter, f32) -> f32,
            CallAbi::Thiscall
        );
        assert!(matches!(
            function
                .with_float_arguments(&[(0, Float::F32)])
                .map_err(Error::from),
            Err(Error::Unsupported { .. })
        ));
        // `fastcall` skips the floating-point argument 0, so the wide
        // argument 2 would become the second register argument.
        let function = prepare!(
            4,
            fastcall_float as extern "fastcall" fn(f32, u32, f64, u32) -> f64,
            CallAbi::Fastcall
        )
        .with_wide_arguments(&[2])
        .expect("a wide stack argument");
        assert!(matches!(
            function.with_float_arguments(&[(0, Float::F32)]),
            Err(LocalError::Unsupported { .. })
        ));
        // Declared both ways.
        assert!(matches!(
            function.with_float_arguments(&[(2, Float::F64)]),
            Err(LocalError::InvalidArgument { index: 2, .. })
        ));
    }

    #[test]
    fn register_arguments_cannot_be_wide() {
        let function = prepare!(
            2,
            thiscall_wide as extern "thiscall" fn(*mut Counter, u64) -> u64,
            CallAbi::Thiscall
        );
        assert!(matches!(
            function.with_wide_arguments(&[0]).map_err(Error::from),
            Err(Error::Unsupported { .. })
        ));
        let function = prepare!(
            4,
            fastcall_mix as extern "fastcall" fn(u32, u32, u32, u32) -> u32,
            CallAbi::Fastcall
        );
        assert!(matches!(
            function.with_wide_arguments(&[1]),
            Err(LocalError::Unsupported { .. })
        ));
    }
}
