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
