//! End-to-end tests of in-process calls through the public API.
//!
//! Each test calls Rust functions of the matching convention in this test
//! process. The Linux host runs the SysV AMD64 cases natively; `just
//! wine-test` runs the Microsoft x64 and the four `x86` conventions under
//! Wine.

use memdiver_call::local::{LocalError, LocalFunction};
use memdiver_call::{Address, CallAbi, Error};

/// A value that only survives a call when every bit is passed through.
const WIDE: u64 = 0x1122_3344_5566_7788;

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
