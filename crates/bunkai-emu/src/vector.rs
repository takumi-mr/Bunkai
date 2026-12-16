//! Operations shared by the fixed-width vector register files.
#[derive(Clone, Copy)]
pub(crate) enum Op {
    Add,
    Sub,
    Mul,
    Div,
}

pub(crate) fn half(regs: &[u128], index: usize) -> u64 {
    regs.get(index / 2)
        .map_or(0, |v| (v >> ((index & 1) * 64)) as u64)
}
pub(crate) fn set_half(regs: &mut [u128], index: usize, v: u64) {
    if let Some(slot) = regs.get_mut(index / 2) {
        let shift = (index & 1) * 64;
        *slot = (*slot & !((u64::MAX as u128) << shift)) | ((v as u128) << shift);
    }
}
pub(crate) fn low(bits: usize) -> u128 {
    u128::MAX >> (128 - bits)
}

pub(crate) fn lanes(
    a: u128,
    b: u128,
    bits: usize,
    width: usize,
    op: impl Fn(u128, u128) -> u128,
) -> u128 {
    let mut result = 0;
    let mask = low(bits);
    for offset in (0..width).step_by(bits) {
        result |= (op((a >> offset) & mask, (b >> offset) & mask) & mask) << offset;
    }
    result
}

// Default rounding only. Guest exception status and NaN payloads are not modeled.
pub(crate) fn float(a: u128, b: u128, bits: usize, width: usize, op: Op) -> u128 {
    lanes(a, b, bits, width, |x, y| {
        if bits == 32 {
            let (x, y) = (f32::from_bits(x as u32), f32::from_bits(y as u32));
            match op {
                Op::Add => x + y,
                Op::Sub => x - y,
                Op::Mul => x * y,
                Op::Div => x / y,
            }
            .to_bits() as u128
        } else {
            let (x, y) = (f64::from_bits(x as u64), f64::from_bits(y as u64));
            match op {
                Op::Add => x + y,
                Op::Sub => x - y,
                Op::Mul => x * y,
                Op::Div => x / y,
            }
            .to_bits() as u128
        }
    })
}

pub(crate) fn scalar(raw: u64, double: bool) -> f64 {
    if double {
        f64::from_bits(raw)
    } else {
        f32::from_bits(raw as u32) as f64
    }
}

pub(crate) fn signaling_nan(raw: u64, double: bool) -> bool {
    let quiet = if double { 51 } else { 22 };
    scalar(raw, double).is_nan() && raw & (1 << quiet) == 0
}
