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
