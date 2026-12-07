//! The x87 80-bit extended format, read from a stopped thread's `ST0`.
//!
//! A 32-bit Windows function returns `float` and `double` in `ST0`. Under
//! Wine the backend cannot run an `fstp` in the target, so it reads the
//! register from the thread's floating-point state and converts it here the
//! way `fstp` would in the default rounding mode: to the nearest
//! representable value, ties to even, with subnormal results, overflow to
//! infinity, and NaN payloads kept as far as they fit.

use crate::types::Float;

/// `ST0` as stored in the `FXSAVE` image: 64-bit significand with an explicit
/// integer bit, then a 16-bit sign and exponent.
pub(crate) type Extended = [u8; 10];

/// Exponent bias of the extended format.
const EXTENDED_BIAS: i64 = 16383;

/// Converts an extended value to the bits of `float`, rounding to nearest,
/// ties to even.
pub(crate) fn to_bits(value: &Extended, float: Float) -> u64 {
    let (fraction_bits, exponent_bits) = match float {
        Float::F32 => (23u32, 8u32),
        Float::F64 => (52u32, 11u32),
    };
    let significand = u64::from_le_bytes([
        value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7],
    ]);
    let top = u16::from_le_bytes([value[8], value[9]]);
    let sign = u64::from(top >> 15) << (fraction_bits + exponent_bits);
    let exponent = i64::from(top & 0x7FFF);
    let max_exponent = (1u64 << exponent_bits) - 1;
    let fraction_mask = (1u64 << fraction_bits) - 1;

    if exponent == 0x7FFF {
        // Infinity when the fraction below the integer bit is zero, NaN
        // otherwise; a NaN keeps its quiet bit and its top payload bits.
        let fraction = significand << 1;
        if fraction == 0 {
            return sign | (max_exponent << fraction_bits);
        }
        let payload = (fraction >> (64 - fraction_bits)) | (1 << (fraction_bits - 1));
        return sign | (max_exponent << fraction_bits) | (payload & fraction_mask);
    }
    if significand == 0 {
        return sign;
    }

    // value = significand * 2^(exponent - bias - 63); a zero exponent is the
    // extended denormal, which scales like exponent 1.
    let shift = i64::from(significand.leading_zeros());
    let normalized = significand << shift;
    let unbiased = exponent.max(1) - EXTENDED_BIAS - shift;
    let bias = (1i64 << (exponent_bits - 1)) - 1;
    let target = unbiased + bias;

    if target >= max_exponent as i64 {
        return sign | (max_exponent << fraction_bits);
    }
    // Keep `fraction_bits + 1` significant bits for a normal result, fewer
    // for a subnormal one.
    let drop = i64::from(63 - fraction_bits) + if target < 1 { 1 - target } else { 0 };
    let rounded = round_shift(normalized, drop);
    if target < 1 {
        // A subnormal result has exponent field zero; rounding up into the
        // smallest normal carries into the exponent field by itself.
        return sign | rounded;
    }
    if rounded >> (fraction_bits + 1) != 0 {
        // Rounding carried out of the significand: 1.11..1 became 10.0..0.
        let exponent = target as u64 + 1;
        if exponent >= max_exponent {
            return sign | (max_exponent << fraction_bits);
        }
        return sign | (exponent << fraction_bits);
    }
    sign | ((target as u64) << fraction_bits) | (rounded & fraction_mask)
}

/// Shifts `value` right by `drop` bits, rounding to nearest, ties to even.
fn round_shift(value: u64, drop: i64) -> u64 {
    if drop <= 0 {
        return value;
    }
    if drop > 64 {
        // Below half of the smallest step: rounds to zero.
        return 0;
    }
    let wide = u128::from(value);
    let drop = drop as u32;
    let kept = (wide >> drop) as u64;
    let remainder = wide & ((1u128 << drop) - 1);
    let half = 1u128 << (drop - 1);
    if remainder > half || (remainder == half && kept & 1 == 1) {
        kept + 1
    } else {
        kept
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes an `f64` exactly in the extended format.
    fn from_f64(value: f64) -> Extended {
        let bits = value.to_bits();
        let sign = ((bits >> 63) as u16) << 15;
        let exponent = ((bits >> 52) & 0x7FF) as i64;
        let fraction = bits & ((1 << 52) - 1);
        let (exponent, significand) = match exponent {
            0x7FF => (0x7FFF, (1u64 << 63) | (fraction << 11)),
            0 if fraction == 0 => (0, 0),
            0 => {
                // A binary64 subnormal is a normal extended value.
                let shift = i64::from(fraction.leading_zeros()) - 11;
                (1 - 1023 - shift + EXTENDED_BIAS, (fraction << 11) << shift)
            }
            _ => (
                exponent - 1023 + EXTENDED_BIAS,
                (1u64 << 63) | (fraction << 11),
            ),
        };
        let mut out = [0u8; 10];
        out[..8].copy_from_slice(&significand.to_le_bytes());
        out[8..].copy_from_slice(&(sign | exponent as u16).to_le_bytes());
        out
    }

    fn extended(sign: bool, exponent: u16, significand: u64) -> Extended {
        let mut out = [0u8; 10];
        out[..8].copy_from_slice(&significand.to_le_bytes());
        out[8..].copy_from_slice(&((u16::from(sign) << 15) | exponent).to_le_bytes());
        out
    }

    #[test]
    fn every_kind_of_f64_survives_the_round_trip() {
        for value in [
            0.0,
            -0.0,
            1.0,
            -2.5,
            core::f64::consts::PI,
            f64::MAX,
            f64::MIN_POSITIVE,
            f64::MIN_POSITIVE / 4.0,
            f64::from_bits(1),
            f64::INFINITY,
            f64::NEG_INFINITY,
            1e300,
            -1e-300,
        ] {
            assert_eq!(
                to_bits(&from_f64(value), Float::F64),
                value.to_bits(),
                "{value:e}"
            );
        }
        let nan = to_bits(&from_f64(f64::NAN), Float::F64);
        assert!(f64::from_bits(nan).is_nan());
    }

    #[test]
    fn every_kind_of_f32_survives_the_round_trip() {
        for value in [
            0.0f32,
            -1.5,
            core::f32::consts::E,
            f32::MAX,
            f32::MIN_POSITIVE,
            f32::from_bits(1),
            f32::from_bits(0x007F_FFFF),
            f32::INFINITY,
        ] {
            assert_eq!(
                to_bits(&from_f64(f64::from(value)), Float::F32),
                u64::from(value.to_bits()),
                "{value:e}"
            );
        }
    }

    #[test]
    fn rounding_is_to_nearest_with_ties_to_even() {
        // 1 + 2^-24 is exactly halfway between 1.0 and the next f32: ties to
        // the even 1.0. 1 + 3 * 2^-24 is halfway again and goes up to even.
        let one = 1u64 << 63;
        let half_ulp = 1u64 << (63 - 24);
        assert_eq!(
            to_bits(&extended(false, 0x3FFF, one | half_ulp), Float::F32),
            u64::from(1.0f32.to_bits())
        );
        assert_eq!(
            to_bits(&extended(false, 0x3FFF, one | (3 * half_ulp)), Float::F32),
            u64::from(1.0f32.to_bits()) + 2
        );
        // Just above halfway rounds up.
        assert_eq!(
            to_bits(&extended(false, 0x3FFF, one | half_ulp | 1), Float::F32),
            u64::from(1.0f32.to_bits()) + 1
        );
        // Every significand bit set rounds up into the next binade.
        assert_eq!(
            to_bits(&extended(false, 0x3FFF, u64::MAX), Float::F64),
            2.0f64.to_bits()
        );
    }

    #[test]
    fn out_of_range_values_overflow_and_underflow() {
        // 2^128 is above f32::MAX; the extended format holds far more.
        assert_eq!(
            to_bits(&extended(true, 0x3FFF + 128, 1 << 63), Float::F32),
            u64::from(f32::NEG_INFINITY.to_bits())
        );
        // 2^-1100 is below half the smallest f64 subnormal.
        assert_eq!(
            to_bits(&extended(false, 0x3FFF - 1100, 1 << 63), Float::F64),
            0
        );
        // 2^-1074 is the smallest f64 subnormal.
        assert_eq!(
            to_bits(&extended(false, 0x3FFF - 1074, 1 << 63), Float::F64),
            1
        );
        // An extended denormal is far below any f32.
        assert_eq!(to_bits(&extended(true, 0, 1), Float::F32), 1 << 31);
    }
}
