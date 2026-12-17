//! IEEE binary16 conversions for A64 scalar and Advanced SIMD instructions.
use super::{Arm64, Op};

pub(super) fn decode(h: u16) -> (f64, bool) {
    let frac = h & 0x3ff;
    let magnitude = match (h >> 10) & 31 {
        0 => f64::from(frac) / 16777216.0,
        31 => f64::from_bits(0x7ff0_0000_0000_0000 | (u64::from(frac) << 42)),
        exp => f64::from_bits(((u64::from(exp) + 1008) << 52) | (u64::from(frac) << 42)),
    };
    (
        if h & 0x8000 == 0 {
            magnitude
        } else {
            -magnitude
        },
        h & 0x7e00 == 0x7c00 && frac != 0,
    )
}

impl Arm64 {
    pub(super) fn widen_half(&mut self, h: u16, double: bool) -> u64 {
        let (x, signaling) = decode(h);
        if signaling {
            self.fpsr |= 1;
        }
        if x.is_nan() {
            let sign = u64::from(h >> 15);
            let payload = u64::from(h & 1023);
            return if double {
                sign << 63 | 0x7ff8_0000_0000_0000 | payload << 42
            } else {
                sign << 31 | 0x7fc0_0000 | payload << 13
            };
        }
        if double {
            x.to_bits()
        } else {
            (x as f32).to_bits().into()
        }
    }

    pub(super) fn narrow_half(&mut self, raw: u64, double: bool) -> u16 {
        let x = crate::vector::scalar(raw, double);
        if x.is_nan() {
            if crate::vector::signaling_nan(raw, double) {
                self.fpsr |= 1;
            }
            let (sign, frac) = if double { (63, 42) } else { (31, 13) };
            return (((raw >> sign) as u16 & 1) << 15) | 0x7e00 | ((raw >> frac) as u16 & 1023);
        }
        self.round_half(x)
    }

    pub(super) fn half_math(&mut self, a: u128, b: u128, width: usize, op: Op) -> u128 {
        let mut out = 0;
        for offset in (0..width).step_by(16) {
            let left = (a >> offset) as u16;
            let right = (b >> offset) as u16;
            let (x, sx) = decode(left);
            let (y, sy) = decode(right);
            // Signaling operands take priority over quiet NaNs.
            let result = if sx || sy || x.is_nan() || y.is_nan() {
                if sx || sy {
                    self.fpsr |= 1;
                }
                let nan = if sx || (!sy && x.is_nan()) {
                    left
                } else {
                    right
                };
                nan | 0x200
            } else {
                // Binary64 holds every exact binary16 sum and product. Quotients
                // have ample guard bits before the single rounding to binary16.
                let z = match op {
                    Op::Add => x + y,
                    Op::Sub => x - y,
                    Op::Mul => x * y,
                    Op::Div => {
                        if y == 0.0 && x != 0.0 && x.is_finite() {
                            self.fpsr |= 2;
                        }
                        x / y
                    }
                };
                if z.is_nan() {
                    self.fpsr |= 1;
                    0x7e00
                } else if z == 0.0
                    && self.fpcr >> 22 == 2
                    && match op {
                        Op::Add => (left ^ right) & 0x8000 != 0,
                        Op::Sub => (left ^ right) & 0x8000 == 0,
                        _ => false,
                    }
                {
                    // Exact cancellation rounds to -0 only toward -infinity.
                    0x8000
                } else {
                    self.round_half(z)
                }
            };
            out |= u128::from(result) << offset;
        }
        out
    }

    pub(super) fn integer_half(&mut self, raw: u64, width: u32, unsigned: bool, frac: u32) -> u16 {
        let value = if unsigned {
            i128::from(raw)
        } else {
            i128::from(((raw << (64 - width)) as i64) >> (64 - width))
        };
        self.round_fixed(value, frac)
    }

    pub(super) fn half_integer(
        &mut self,
        raw: u16,
        width: u32,
        unsigned: bool,
        mode: u32,
        frac: u32,
    ) -> u64 {
        let value = decode(raw).0 * (1u128 << frac) as f64;
        let rounded = match mode {
            0 => value.round_ties_even(),
            1 => value.ceil(),
            2 => value.floor(),
            3 => value.trunc(),
            4 => value.round(),
            _ => unreachable!(),
        };
        let bound = 1i128 << (width - u32::from(!unsigned));
        let min = if unsigned { 0 } else { -bound };
        if rounded.is_nan() || rounded < min as f64 || rounded >= bound as f64 {
            self.fpsr |= 1;
        } else if rounded != value {
            self.fpsr |= 16;
        }
        // Rust's saturating cast also maps NaN to zero.
        (rounded as i128).clamp(min, bound - 1) as u64 & (u64::MAX >> (64 - width))
    }

    pub(super) fn half_sqrt(&mut self, h: u16) -> u16 {
        let (x, signal) = decode(h);
        if signal || x < 0.0 {
            self.fpsr |= 1;
        }
        if x.is_nan() {
            h | 0x200
        } else if x < 0.0 {
            0x7e00
        } else {
            self.round_half(x.sqrt())
        }
    }

    pub(super) fn half_mulx(&mut self, a: u128, b: u128, width: usize) -> u128 {
        let mut result = 0;
        for i in (0..width).step_by(16) {
            let (x, y) = ((a >> i) as u16, (b >> i) as u16);
            // FMULX defines zero times infinity as a signed two.
            let lane = match (x & 0x7fff, y & 0x7fff) {
                (0, 0x7c00) | (0x7c00, 0) => u128::from(0x4000 | ((x ^ y) & 0x8000)),
                _ => self.half_math(x.into(), y.into(), 16, Op::Mul),
            };
            result |= lane << i;
        }
        result
    }

    pub(super) fn half_accumulate(
        &mut self,
        d: usize,
        n: usize,
        rhs: u128,
        width: usize,
        subtract: bool,
    ) -> u128 {
        let sign = u16::from(subtract) << 15;
        let mut result = 0;
        for i in (0..width).step_by(16) {
            let h = self.half_fma(
                (self.v[n] >> i) as u16 ^ sign,
                (rhs >> i) as u16,
                (self.v[d] >> i) as u16,
            );
            result |= u128::from(h) << i;
        }
        result
    }

    pub(super) fn half_fma(&mut self, left: u16, right: u16, addend: u16) -> u16 {
        let (x, _) = decode(left);
        let (y, _) = decode(right);
        let (z, _) = decode(addend);
        let invalid_product = (x == 0.0 && y.is_infinite()) || (y == 0.0 && x.is_infinite());
        let operands = [addend, left, right];
        if let Some(nan) = operands.into_iter().find(|&v| decode(v).1) {
            self.fpsr |= 1;
            return nan | 0x200;
        }
        if invalid_product {
            self.fpsr |= 1;
            return 0x7e00;
        }
        if let Some(nan) = operands.into_iter().find(|&v| decode(v).0.is_nan()) {
            return nan;
        }
        let product = x * y;
        if product.is_infinite() || z.is_infinite() {
            if (product + z).is_nan() {
                self.fpsr |= 1;
                return 0x7e00;
            }
            return self.round_half(product + z);
        }
        // Every half is a multiple of 2^-24. Accumulate exactly in units
        // of 2^-48, even when a tiny product breaks a tie or changes IXC.
        let scale = (1u64 << 48) as f64;
        let sum = (product * scale) as i128 + (z * scale) as i128;
        if sum == 0 {
            let negative = if product.is_sign_negative() == z.is_sign_negative() {
                z.is_sign_negative()
            } else {
                self.fpcr >> 22 == 2
            };
            return if negative { 0x8000 } else { 0 };
        }
        self.round_fixed(sum, 48)
    }

    fn round_fixed(&mut self, sum: i128, frac: u32) -> u16 {
        // Keep a sticky bit so truncation to binary64 cannot turn a value
        // just above a binary16 midpoint into an exact tie.
        let mag = sum.unsigned_abs();
        let shift = (128 - mag.leading_zeros()).saturating_sub(53);
        let sticky = u128::from(mag & ((1 << shift) - 1) != 0);
        let value = (((mag >> shift) | sticky) << shift) as f64 / (1u128 << frac) as f64;
        self.round_half(if sum < 0 { -value } else { value })
    }

    fn round_half(&mut self, x: f64) -> u16 {
        let sign = if x.is_sign_negative() { 0x8000 } else { 0 };
        if x.is_infinite() {
            return sign | 0x7c00;
        }
        let mag = x.abs();
        // Scale by an exact power of two so the integer part is the
        // significand, including the implicit bit for normal results.
        let exp = ((mag.to_bits() >> 52) as i32 - 1023).clamp(-14, 16);
        let scaled = mag * f64::from_bits(((1023 + 10 - exp) as u64) << 52);
        let mode = self.fpcr >> 22 & 3;
        let away = (mode == 1 && sign == 0) || (mode == 2 && sign != 0);
        let rounded = if mode == 0 {
            scaled.round_ties_even()
        } else if away {
            scaled.ceil()
        } else {
            scaled.floor()
        };
        // A carry out of the significand increments the exponent.
        let encoded = (((exp + 14) as u32) << 10).saturating_add(rounded as u32);
        if encoded >= 0x7c00 {
            self.fpsr |= 0x14;
            return sign | if mode == 0 || away { 0x7c00 } else { 0x7bff };
        }
        if scaled != rounded {
            self.fpsr |= if mag < 1.0 / 16384.0 { 0x18 } else { 0x10 };
        }
        sign | encoded as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_half_encodings_round_trip_except_nan_quieting() {
        let mut cpu = Arm64::default();
        for bits in 0..=u16::MAX {
            for double in [false, true] {
                cpu.fpsr = 0;
                let widened = cpu.widen_half(bits, double);
                let back = cpu.narrow_half(widened, double);
                let signaling = bits & 0x7fff > 0x7c00 && bits & 0x7fff < 0x7e00;
                assert_eq!(back, if signaling { bits | 0x200 } else { bits });
                assert_eq!(cpu.fpsr, u64::from(signaling));
            }
        }
    }
}
