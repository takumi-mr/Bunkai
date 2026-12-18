//! Scalar floating-point operations. Keep raw bits for signs and NaN payloads.
use super::{Arm64, half};

fn layout(kind: u32) -> (u32, u32) {
    match kind {
        0 => (32, 23),
        1 => (64, 52),
        3 => (16, 10),
        _ => unreachable!(),
    }
}

pub(super) fn immediate(kind: u32, imm: u8) -> u128 {
    let (width, frac) = layout(kind);
    let bias = (1u128 << (width - frac - 2)) - 1;
    let exponent = bias + u128::from((imm >> 4 & 7) ^ 4) - 3;
    (u128::from(imm >> 7) << (width - 1))
        | (exponent << frac)
        | (u128::from(imm & 15) << (frac - 4))
}

fn value(kind: u32, raw: u64) -> f64 {
    match kind {
        0 => f32::from_bits(raw as u32) as f64,
        1 => f64::from_bits(raw),
        _ => half::decode(raw as u16).0,
    }
}

impl Arm64 {
    pub(super) fn scalar_unary(&mut self, kind: u32, op: u32, raw: u64) -> u128 {
        let (width, frac) = layout(kind);
        let sign = 1u64 << (width - 1);
        let bits = raw & (sign | (sign - 1));
        match op {
            0 => return bits.into(),
            1 => return (bits & !sign).into(),
            2 => return (bits ^ sign).into(),
            _ => (),
        }
        let x = value(kind, bits);
        let quiet = 1u64 << (frac - 1);
        if x.is_nan() {
            if bits & quiet == 0 {
                self.fpsr |= 1;
            }
            return (bits | quiet).into();
        }
        if op == 3 {
            if x < 0.0 {
                self.fpsr |= 1;
                return (sign - quiet).into();
            }
            return if kind == 0 {
                (x as f32).sqrt().to_bits().into()
            } else {
                x.sqrt().to_bits().into()
            };
        }
        let mode = if op >= 14 {
            self.fpcr >> 22 & 3
        } else {
            u64::from(op - 8)
        };
        let y = match mode {
            0 => x.round_ties_even(),
            1 => x.ceil(),
            2 => x.floor(),
            3 => x.trunc(),
            _ => x.round(),
        };
        if op == 14 && x != y {
            self.fpsr |= 16;
        }
        match kind {
            0 => (y as f32).to_bits().into(),
            1 => y.to_bits().into(),
            _ => self.narrow_half(y.to_bits(), true).into(),
        }
    }
}

pub(super) fn mask(kind: u32) -> u128 {
    (1u128 << layout(kind).0) - 1
}
impl Arm64 {
    pub(super) fn scalar_extreme(&mut self, kind: u32, op: u32, a: u128, b: u128) -> u128 {
        let (a, b) = (a & mask(kind), b & mask(kind));
        let (x, y) = (value(kind, a as u64), value(kind, b as u64));
        let quiet = 1u128 << (layout(kind).1 - 1);
        // Signaling NaNs take priority even for the numeric variants.
        for (v, raw) in [(x, a), (y, b)] {
            if v.is_nan() && raw & quiet == 0 {
                self.fpsr |= 1;
                return raw | quiet;
            }
        }
        if x.is_nan() || y.is_nan() {
            return if op & 2 != 0 && x.is_nan() != y.is_nan() {
                if x.is_nan() { b } else { a }
            } else if x.is_nan() {
                a
            } else {
                b
            };
        }
        let min = op & 1 != 0;
        if x == y {
            // The sign of zero breaks ties.
            if min { a | b } else { a & b }
        } else if (x < y) == min {
            a
        } else {
            b
        }
    }

    pub(super) fn scalar_fma(&mut self, kind: u32, x: u64, y: u64, z: u64) -> u128 {
        let (a, b, c) = (value(kind, x), value(kind, y), value(kind, z));
        let quiet = 1u64 << (layout(kind).1 - 1);
        let invalid = (a == 0. && b.is_infinite()) || (b == 0. && a.is_infinite());
        // A64 processes the addend first, with signaling NaNs before quiet ones.
        let operands = [(c, z), (a, x), (b, y)];
        for (v, raw) in operands {
            if v.is_nan() && raw & quiet == 0 {
                self.fpsr |= 1;
                return u128::from(raw | quiet) & mask(kind);
            }
        }
        if !invalid {
            for (v, raw) in operands {
                if v.is_nan() {
                    return u128::from(raw) & mask(kind);
                }
            }
        }
        // Preserve a single rounding at the selected precision.
        let bits = if kind == 0 {
            u64::from((a as f32).mul_add(b as f32, c as f32).to_bits())
        } else {
            a.mul_add(b, c).to_bits()
        };
        if value(kind, bits).is_nan() {
            self.fpsr |= 1;
            return if kind == 0 {
                0x7fc00000
            } else {
                0x7ff8000000000000
            };
        }
        bits.into()
    }
}
