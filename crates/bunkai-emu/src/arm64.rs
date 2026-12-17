//! Little-endian A64 integer and SIMD subset.
mod half;
use crate::vector::{self, Op};
use crate::{Cpu, Fault, Flow, Memory, Trap};

#[derive(Default)]
pub(crate) struct Arm64 {
    // x0..x30, sp, nzcv. Keeping flags visible also makes reverse steps precise.
    r: [u64; 32],
    v: [u128; 32],
    flags: u64,
    fpcr: u64,
    fpsr: u64,
    pc: u64,
}

fn signed(v: u32, n: u32) -> u64 {
    ((v << (32 - n)) as i32 >> (32 - n)) as u64
}

fn shift(v: u64, kind: u32, count: u32, wide: bool) -> u64 {
    if wide {
        match kind {
            0 => v << count,
            1 => v >> count,
            2 => ((v as i64) >> count) as u64,
            _ => v.rotate_right(count),
        }
    } else {
        let v = v as u32;
        (match kind {
            0 => v << count,
            1 => v >> count,
            2 => ((v as i32) >> count) as u32,
            _ => v.rotate_right(count),
        }) as u64
    }
}

fn extend(value: u64, option: u32) -> u64 {
    let sh = 64 - (8 << (option & 3));
    if option & 4 != 0 {
        ((value << sh) as i64 >> sh) as u64
    } else {
        value << sh >> sh
    }
}

// SBFM, BFM and UBFM. A wrapped field inserts the low source bits above bit zero.
fn bitfield(w: u32, src: u64, dst: u64) -> Result<u64, Trap> {
    let wide = w >> 31 != 0;
    let bits = if wide { 64 } else { 32 };
    let (r, s) = (w >> 16 & 63, w >> 10 & 63);
    if (w >> 22 & 1 != 0) != wide || r >= bits || s >= bits {
        return Err(Trap::Illegal(w));
    }
    let (from, to, len) = if s >= r {
        (r, 0, s - r + 1)
    } else {
        (0, bits - r, s + 1)
    };
    let low = u64::MAX >> (64 - len);
    let v = (src >> from & low) << to;
    Ok(match w >> 29 & 3 {
        0 => {
            let sh = 64 - to - len;
            ((v << sh) as i64 >> sh) as u64
        }
        1 => dst & !(low << to) | v,
        2 => v,
        _ => return Err(Trap::Illegal(w)),
    })
}

// N:~imms selects the size of the repeating element. Rotate a nonempty,
// non-full run of ones within each element.
fn logical_mask(w: u32, width: u32) -> Result<u64, Trap> {
    let s = w >> 10 & 63;
    let code = (w >> 22 & 1) << 6 | (!s & 63);
    if code < 2 {
        return Err(Trap::Illegal(w));
    }
    let bits = 1 << code.ilog2();
    let ones = (s & (bits - 1)) + 1;
    if bits > width || ones == bits {
        return Err(Trap::Illegal(w));
    }
    let rotation = (w >> 16) & (bits - 1);
    let mut pattern = (1u64 << ones) - 1;
    let mut filled = bits;
    while filled < 64 {
        pattern |= pattern << filled;
        filled *= 2;
    }
    Ok(pattern.rotate_right(rotation))
}

fn permute(w: u32, a: u128, b: u128) -> Result<u128, Trap> {
    let width = if w >> 30 & 1 != 0 { 128 } else { 64 };
    let size = 8 << (w >> 22 & 3);
    let lanes = width / size;
    let part = (w >> 14 & 1) * lanes / 2;
    let kind = w >> 12 & 3;
    if lanes < 2 || kind == 0 {
        return Err(Trap::Illegal(w));
    }
    let mask = vector::low(size as usize);
    let mut out = 0;
    for i in 0..lanes {
        // Number lanes consecutively across both sources.
        let index = match kind {
            1 => 2 * i + (w >> 14 & 1),                      // UZP
            2 => (i % 2) * lanes + (i & !1) + (w >> 14 & 1), // TRN
            _ => (i % 2) * lanes + i / 2 + part,             // ZIP
        };
        let src = if index < lanes { a } else { b };
        out |= ((src >> (size * (index % lanes))) & mask) << (i * size);
    }
    Ok(out)
}

// Normalize scalar and half-precision encodings to the vector single-precision opcode.
fn comparison_format(w: u32) -> Option<(u32, usize)> {
    let v = w & !0x1000_0000;
    let (key, bits) = match v & 0xbf60_0400 {
        0x0e40_0400 | 0x2e40_0400 => ((v & 0xbfa0_fc00) ^ 0x0020_c000, 16),
        0x0e60_0000 | 0x2e60_0000 if v >> 16 & 31 == 24 => (v & 0xbfa0_fc00, 16),
        _ if v & 0x400 != 0 || v >> 16 & 31 == 0 => (v & 0xbfa0_fc00, 32 << (v >> 22 & 1)),
        _ => return None,
    };
    matches!(
        key,
        0x0e20_e400
            | 0x2e20_e400
            | 0x2ea0_e400
            | 0x2e20_ec00
            | 0x2ea0_ec00
            | 0x0ea0_d800
            | 0x2ea0_d800
            | 0x0ea0_e800
            | 0x2ea0_c800
            | 0x0ea0_c800
    )
    .then_some((key, bits))
}

impl Arm64 {
    fn compare_inputs(&mut self, a: u64, b: u64, bits: usize, signal_all: bool) -> (f64, f64) {
        let decode = |raw: u64| {
            if bits != 16 {
                return (
                    vector::scalar(raw, bits == 64),
                    vector::signaling_nan(raw, bits == 64),
                );
            }
            half::decode(raw as u16)
        };
        let ((x, sx), (y, sy)) = (decode(a), decode(b));
        if sx || sy || (signal_all && (x.is_nan() || y.is_nan())) {
            self.fpsr |= 1;
        }
        (x, y)
    }

    fn compare_lanes(
        &mut self,
        w: u32,
        n: usize,
        m: usize,
        key: u32,
        bits: usize,
    ) -> Result<u128, Trap> {
        let width = match w >> 28 & 5 {
            0 if bits != 64 => 64,
            4 => 128,
            5 => bits,
            _ => return Err(Trap::Illegal(w)),
        };
        let zero = w & 0x400 == 0;
        let rhs = if zero { 0 } else { self.v[m] };
        let mut result = 0;
        for at in (0..width).step_by(bits) {
            let (a, b) = ((self.v[n] >> at) as u64, (rhs >> at) as u64);
            let quiet = matches!(key, 0x0e20_e400 | 0x0ea0_d800);
            let (x, y) = self.compare_inputs(a, b, bits, !quiet);
            let yes = match key {
                0x0e20_e400 | 0x0ea0_d800 => x == y,
                0x2e20_e400 | 0x2ea0_c800 => x >= y,
                0x2ea0_e400 | 0x0ea0_c800 => x > y,
                0x2ea0_d800 => x <= y,
                0x0ea0_e800 => x < y,
                0x2e20_ec00 => x.abs() >= y.abs(),
                0x2ea0_ec00 => x.abs() > y.abs(),
                _ => return Err(Trap::Illegal(w)),
            };
            if yes {
                result |= vector::low(bits) << at;
            }
        }
        Ok(result)
    }

    fn x(&self, i: usize) -> u64 {
        if i == 31 { 0 } else { self.r[i] }
    }
    fn put(&mut self, i: usize, v: u64) {
        if i != 31 {
            self.r[i] = v
        }
    }
    fn arithmetic_flags(&mut self, a: u64, b: u64, res: u64, mask: u64, sub: bool) {
        let sign = mask ^ (mask >> 1);
        let carry = if sub { a >= b } else { res < a };
        let overflow = ((a ^ res) & (if sub { a ^ b } else { !(a ^ b) }) & sign) != 0;
        self.flags = ((res & sign != 0) as u64) << 31
            | ((res == 0) as u64) << 30
            | (carry as u64) << 29
            | (overflow as u64) << 28;
    }
    fn cond(&self, c: u32) -> bool {
        let [n, z, carry, v] = [31, 30, 29, 28].map(|i| self.flags & (1u64 << i) != 0);
        let yes = match c >> 1 {
            0 => z,
            1 => carry,
            2 => n,
            3 => v,
            4 => carry && !z,
            5 => n == v,
            6 => n == v && !z,
            _ => return true,
        };
        yes ^ (c & 1 != 0)
    }
    fn fetch(&self, mem: &Memory) -> Result<u32, Trap> {
        if self.pc & 3 != 0 {
            return Err(Trap::Misaligned(self.pc));
        }
        let mut b = [0; 4];
        mem.fetch(self.pc, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }
}
impl Cpu for Arm64 {
    fn bits(&self) -> u32 {
        64
    }
    fn reg_names(&self) -> &'static [&'static str] {
        &[
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25",
            "x26", "x27", "x28", "x29", "x30", "sp", "nzcv", "v0_lo", "v0_hi", "v1_lo", "v1_hi",
            "v2_lo", "v2_hi", "v3_lo", "v3_hi", "v4_lo", "v4_hi", "v5_lo", "v5_hi", "v6_lo",
            "v6_hi", "v7_lo", "v7_hi", "v8_lo", "v8_hi", "v9_lo", "v9_hi", "v10_lo", "v10_hi",
            "v11_lo", "v11_hi", "v12_lo", "v12_hi", "v13_lo", "v13_hi", "v14_lo", "v14_hi",
            "v15_lo", "v15_hi", "v16_lo", "v16_hi", "v17_lo", "v17_hi", "v18_lo", "v18_hi",
            "v19_lo", "v19_hi", "v20_lo", "v20_hi", "v21_lo", "v21_hi", "v22_lo", "v22_hi",
            "v23_lo", "v23_hi", "v24_lo", "v24_hi", "v25_lo", "v25_hi", "v26_lo", "v26_hi",
            "v27_lo", "v27_hi", "v28_lo", "v28_hi", "v29_lo", "v29_hi", "v30_lo", "v30_hi",
            "v31_lo", "v31_hi", "fpcr", "fpsr",
        ]
    }
    fn reg(&self, i: usize) -> u64 {
        if i == 97 {
            self.fpcr
        } else if i == 98 {
            self.fpsr
        } else if i == 32 {
            self.flags
        } else if i > 32 {
            vector::half(&self.v, i - 33)
        } else {
            self.r.get(i).copied().unwrap_or(0)
        }
    }
    fn set_reg(&mut self, i: usize, v: u64) {
        if i == 97 {
            self.fpcr = v & 0xc0_0000
        } else if i == 98 {
            self.fpsr = v & 0x0800_009f
        } else if i == 32 {
            self.flags = v & 0xf0000000
        } else if i < 32 {
            self.r[i] = v
        } else {
            vector::set_half(&mut self.v, i - 33, v)
        }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
    fn set_pc(&mut self, pc: u64) {
        self.pc = pc
    }
    fn reset(&mut self, pc: u64, sp: u64) {
        *self = Self::default();
        self.pc = pc;
        self.r[31] = sp;
    }
    fn indirect(&self, mem: &Memory) -> bool {
        // BR and BLR
        self.fetch(mem)
            .is_ok_and(|w| matches!(w & 0xfffffc1f, 0xd61f0000 | 0xd63f0000))
    }
    fn flow(&self, mem: &Memory) -> Flow {
        match self.fetch(mem) {
            Ok(w) if w >> 26 == 0x25 || w & 0xfffffc1f == 0xd63f0000 => Flow::Call,
            Ok(w) if w & 0xfffffc1f == 0xd65f0000 => Flow::Return,
            _ => Flow::Other,
        }
    }
    fn syscall(&mut self, mem: &mut Memory, out: &mut Vec<u8>) -> Result<Option<i64>, Fault> {
        let (ret, exit) =
            crate::cpu::linux(self.r[8], [self.r[0], self.r[1], self.r[2]], mem, out)?;
        self.r[0] = ret;
        Ok(exit)
    }
    fn step(&mut self, mem: &mut Memory) -> Result<(), Trap> {
        let w = self.fetch(mem)?;
        let d = (w & 31) as usize;
        let n = (w >> 5 & 31) as usize;
        let m = (w >> 16 & 31) as usize;
        let wide = w >> 31 != 0;
        let mask = if wide { u64::MAX } else { u32::MAX as u64 };
        let mut next = self.pc.wrapping_add(4);
        let illegal = Trap::Illegal(w);
        let count = w >> 10 & 63;
        let kind = w >> 22 & 3;
        let width = if wide { 64 } else { 32 };
        match w {
            _ if w & 0x1fe0_fc00 == 0x1a00_0000 => {
                // SBC adds the complemented operand and C (one means no borrow).
                let a = self.x(n) & mask;
                let b = if w & (1 << 30) != 0 {
                    !self.x(m)
                } else {
                    self.x(m)
                } & mask;
                let carry = self.flags >> 29 & 1;
                let result = a.wrapping_add(b).wrapping_add(carry) & mask;
                if w & (1 << 29) != 0 {
                    self.arithmetic_flags(a, b, result, mask, false);
                    // With carry-in, wrapping can also yield exactly a.
                    if carry != 0 && result == a {
                        self.flags |= 1 << 29;
                    }
                }
                self.put(d, result);
            }
            _ if w & 0x7fe0_f800 == 0x1ac0_0800 => {
                let (a, b) = (self.x(n) & mask, self.x(m) & mask);
                let result = if b == 0 {
                    0
                } else if w & 0x400 == 0 {
                    a / b
                } else if wide {
                    (a as i64).wrapping_div(b as i64) as u64
                } else {
                    (a as i32).wrapping_div(b as i32) as u32 as u64
                };
                self.put(d, result);
            }
            _ if w & 0x3fe0_0410 == 0x3a40_0000 => {
                if self.cond(w >> 12 & 15) {
                    let a = self.x(n) & mask;
                    let b = if w & 0x800 != 0 {
                        m as u64
                    } else {
                        self.x(m) & mask
                    };
                    let sub = w >> 30 & 1 != 0;
                    let res = if sub {
                        a.wrapping_sub(b)
                    } else {
                        a.wrapping_add(b)
                    } & mask;
                    self.arithmetic_flags(a, b, res, mask, sub);
                } else {
                    self.flags = ((w & 15) as u64) << 28;
                }
            }
            _ if w & 0xbfe0_8c00 == 0x0e00_0000 => {
                // Each table register contributes all 16 bytes, even for an 8-byte result.
                let length = 16 * (1 + (w >> 13 & 3) as usize);
                let count = if w >> 30 & 1 != 0 { 16 } else { 8 };
                let mut result = [0; 16];
                for (i, byte) in result[..count].iter_mut().enumerate() {
                    let index = (self.v[m] >> (8 * i)) as u8 as usize;
                    if index < length {
                        let reg = (n + index / 16) % 32;
                        *byte = (self.v[reg] >> (8 * (index % 16))) as u8;
                    } else if w & 0x1000 != 0 {
                        *byte = (self.v[d] >> (8 * i)) as u8;
                    }
                }
                self.v[d] = u128::from_le_bytes(result);
            }
            _ if w & 0x3fe00800 == 0x1a800000 => {
                let result = if self.cond(w >> 12 & 15) {
                    self.x(n)
                } else {
                    let b = self.x(m);
                    let v = if w >> 30 & 1 != 0 { !b } else { b };
                    v.wrapping_add((w >> 10 & 1) as u64)
                };
                self.put(d, result & mask);
            }
            _ if w & 0x1f800000 == 0x13000000 => {
                self.put(d, bitfield(w, self.x(n), self.x(d))? & mask)
            }
            _ if w & 0x7fff_e000 == 0x5ac0_0000 => {
                let x = self.x(n) & mask;
                let result = match count {
                    0 => x.reverse_bits() >> (64 - width),
                    1 => ((x & 0x00ff_00ff_00ff_00ff) << 8) | ((x >> 8) & 0x00ff_00ff_00ff_00ff),
                    2 => x.swap_bytes().rotate_left(32),
                    3 if wide => x.swap_bytes(),
                    4 => u64::from(x.leading_zeros() - (64 - width)),
                    5 => {
                        // Count copies of the sign bit, excluding the bit itself.
                        let normalized = if x >> (width - 1) == 0 { x } else { x ^ mask };
                        u64::from(normalized.leading_zeros() - (64 - width) - 1)
                    }
                    _ => return Err(illegal),
                };
                self.put(d, result);
            }
            _ if w & 0x7fe0f000 == 0x1ac02000 => self.put(
                d,
                shift(self.x(n), w >> 10 & 3, self.x(m) as u32 & (width - 1), wide),
            ),
            0xd503201f => {}
            _ if w & 0xffdf_ffc0 == 0xd51b_4400 => {
                let reg = 97 + (w >> 5 & 1) as usize;
                if w >> 21 & 1 != 0 {
                    self.put(d, self.reg(reg))
                } else {
                    self.set_reg(reg, self.x(d))
                }
            }
            _ if w & 0xbf20_8c00 == 0x0e00_0800 => self.v[d] = permute(w, self.v[n], self.v[m])?,
            _ if w & 0xbfe0_8400 == 0x2e00_0000 => {
                let width = if w >> 30 & 1 != 0 { 128 } else { 64 };
                let shift = (w >> 11 & 15) as usize * 8;
                if shift >= width {
                    return Err(illegal);
                }
                let mask = vector::low(width);
                let a = self.v[n] & mask;
                self.v[d] = if shift == 0 {
                    a
                } else {
                    (a >> shift | (self.v[m] << (width - shift))) & mask
                };
            }
            _ if w & 0xff20_fc07 == 0x1e20_2000 || w & 0xff20_0c00 == 0x1e20_0400 => {
                let conditional = w & 0x400 != 0;
                let zero = !conditional && w & 8 != 0;
                let bits = match kind {
                    0 => 32,
                    1 => 64,
                    3 => 16,
                    _ => return Err(illegal),
                };
                if zero && m != 0 {
                    return Err(illegal);
                }
                // FCCMP(E) does not inspect the operands on a failed condition.
                let nzcv = if conditional && !self.cond(w >> 12 & 15) {
                    (w & 15) as u64
                } else {
                    let rhs = if zero { 0 } else { self.v[m] };
                    let (x, y) =
                        self.compare_inputs(self.v[n] as u64, rhs as u64, bits, w & 16 != 0);
                    use std::cmp::Ordering::*;
                    match x.partial_cmp(&y) {
                        Some(Less) => 8,
                        Some(Equal) => 6,
                        Some(Greater) => 2,
                        None => 3,
                    }
                };
                self.flags = nzcv << 28;
            }
            _ if w & 0xfffe_fc00 == 0x1ee6_0000 => {
                if w & 0x10000 == 0 {
                    self.put(d, self.v[n] as u16 as u64)
                } else {
                    self.v[d] = self.x(n) as u16 as u128
                }
            }
            _ if w & 0xffbf_fc00 == 0x1e23_c000 => {
                self.v[d] = self.narrow_half(self.v[n] as u64, w & 0x400000 != 0) as u128;
            }
            _ if w & 0xffff_7c00 == 0x1ee2_4000 => {
                self.v[d] = self.widen_half(self.v[n] as u16, w & 0x8000 != 0) as u128;
            }
            _ if w & 0xbfff_ec00 == 0x0e21_6800 => {
                let high = w & (1 << 30) != 0;
                let input = self.v[n];
                let mut result = 0;
                if w & 0x1000 != 0 {
                    // FCVTL2 reads the upper half of the source.
                    let lanes = input >> if high { 64 } else { 0 };
                    for i in 0..4 {
                        let word = self.widen_half((lanes >> (16 * i)) as u16, false);
                        result |= (word as u128) << (32 * i);
                    }
                } else {
                    // FCVTN2 preserves the low half of the destination.
                    if high {
                        result = self.v[d] & vector::low(64);
                    }
                    for i in 0..4 {
                        let h = self.narrow_half((input >> (32 * i)) as u64, false);
                        result |= (h as u128) << (16 * i + if high { 64 } else { 0 });
                    }
                }
                self.v[d] = result;
            }
            _ if w & 0xffc0_0000 == 0x1fc0_0000 => {
                let a = (w >> 10 & 31) as usize;
                let negate_addend = (w >> 21 & 1) as u16;
                let negate_product = negate_addend ^ (w >> 15 & 1) as u16;
                self.v[d] = self.half_fma(
                    self.v[n] as u16 ^ (negate_product << 15),
                    self.v[m] as u16,
                    self.v[a] as u16 ^ (negate_addend << 15),
                ) as u128;
            }
            _ if w & 0xbf60_fc00 == 0x0e40_0c00 => {
                self.v[d] = self.half_accumulate(
                    d,
                    n,
                    self.v[m],
                    if w & (1 << 30) != 0 { 128 } else { 64 },
                    w & (1 << 23) != 0,
                );
            }
            _ if w & 0xafe0_fc00 == 0x0e40_1c00 => {
                let width = match w >> 28 & 5 {
                    0 => 64,
                    4 => 128,
                    5 => 16,
                    _ => return Err(illegal),
                };
                self.v[d] = self.half_mulx(self.v[n], self.v[m], width);
            }
            _ if matches!(
                w & 0xafc0_f400,
                0x0f00_1000 | 0x0f00_5000 | 0x0f00_9000 | 0x2f00_9000
            ) =>
            {
                let width = match w >> 28 & 5 {
                    0 => 64,
                    4 => 128,
                    5 => 16,
                    _ => return Err(illegal),
                };
                // H:L:M is the index. M is not part of the source register.
                let index = ((w >> 9) & 4) | ((w >> 20) & 3);
                let selected = (self.v[m & 15] >> (16 * index)) as u16;
                let rhs = u128::from(selected) * (u128::MAX / 65535);
                self.v[d] = if w & (1 << 29) != 0 {
                    self.half_mulx(self.v[n], rhs, width)
                } else if w & 0x8000 != 0 {
                    self.half_math(self.v[n], rhs, width, Op::Mul)
                } else {
                    self.half_accumulate(d, n, rhs, width, w & 0x4000 != 0)
                };
            }
            _ if w & 0xffff_fc00 == 0x1ee1_c000 || w & 0xbfff_fc00 == 0x2ef9_f800 => {
                let width = if w & (1 << 28) != 0 {
                    16
                } else if w & (1 << 30) != 0 {
                    128
                } else {
                    64
                };
                let mut result = 0;
                for i in (0..width).step_by(16) {
                    result |= u128::from(self.half_sqrt((self.v[n] >> i) as u16)) << i;
                }
                self.v[d] = result;
            }
            _ if w & 0xffff_fc00 == 0x1e22_c000 => {
                self.v[d] = vector::scalar(self.v[n] as u64, false).to_bits() as u128
            }
            _ if w & 0xffff_fc00 == 0x1e62_4000 => {
                self.v[d] = (f64::from_bits(self.v[n] as u64) as f32).to_bits() as u128
            }
            _ if matches!(w & 0x7ffe_0000, 0x1ec2_0000 | 0x1ed8_0000) => {
                let frac = 64 - count;
                if frac > width {
                    return Err(illegal);
                }
                let unsigned = w & 0x10000 != 0;
                if w & (1 << 20) == 0 {
                    self.v[d] = self.integer_half(self.x(n) & mask, width, unsigned, frac) as u128;
                } else {
                    let result = self.half_integer(self.v[n] as u16, width, unsigned, 3, frac);
                    self.put(d, result);
                }
            }
            _ if w & 0x7ffe_fc00 == 0x1ee2_0000 => {
                self.v[d] = self.integer_half(self.x(n) & mask, width, w & 0x10000 != 0, 0) as u128;
            }
            _ if w & 0x7fe6_fc00 == 0x1ee0_0000 || w & 0x7ffe_fc00 == 0x1ee4_0000 => {
                let mode = if w & 0x40000 != 0 { 4 } else { w >> 19 & 3 };
                let result = self.half_integer(self.v[n] as u16, width, w & 0x10000 != 0, mode, 0);
                self.put(d, result);
            }
            // Half <-> 16-bit integer or fixed point, SIMD scalar and vector forms.
            _ if matches!(
                w & 0x8fff_fc00,
                0x0e79_a800 | 0x0e79_b800 | 0x0e79_c800 | 0x0e79_d800 | 0x0ef9_a800 | 0x0ef9_b800
            ) || matches!(w & 0x8ff0_fc00, 0x0f10_e400 | 0x0f10_fc00) =>
            {
                let lanes = match w >> 28 & 5 {
                    0 => 4,
                    4 => 8,
                    5 => 1,
                    _ => return Err(illegal),
                };
                let unsigned = w & (1 << 29) != 0;
                let frac = if w & (1 << 24) != 0 {
                    16 - (w >> 16 & 15)
                } else {
                    0
                };
                let mode = match w & 0x80_f000 {
                    0xa000 => 0,
                    0x80_a000 => 1,
                    0xb000 => 2,
                    0x80_b000 | 0xf000 => 3,
                    0xc000 => 4,
                    _ => 5,
                };
                let mut result = 0;
                for i in 0..lanes {
                    let input = (self.v[n] >> (16 * i)) as u16;
                    let value = if mode == 5 {
                        self.integer_half(input.into(), 16, unsigned, frac)
                    } else {
                        self.half_integer(input, 16, unsigned, mode, frac) as u16
                    };
                    result |= u128::from(value) << (16 * i);
                }
                self.v[d] = result;
            }
            _ if w & 0x7fbe_fc00 == 0x1e22_0000 => {
                let value = self.x(n) & mask;
                let unsigned = w >> 16 & 1 != 0;
                let signed = if wide {
                    value as i64
                } else {
                    value as i32 as i64
                };
                self.v[d] = if w >> 22 & 1 != 0 {
                    (if unsigned {
                        value as f64
                    } else {
                        signed as f64
                    })
                    .to_bits() as u128
                } else {
                    (if unsigned {
                        value as f32
                    } else {
                        signed as f32
                    })
                    .to_bits() as u128
                };
            }
            _ if w & 0x7fbe_fc00 == 0x1e38_0000 => {
                let v = vector::scalar(self.v[n] as u64, w >> 22 & 1 != 0);
                let unsigned = w >> 16 & 1 != 0;
                let bound = (1u128 << (width - u32::from(!unsigned))) as f64;
                let min = if unsigned { 0.0 } else { -bound };
                if v.is_nan() || v.trunc() < min || v.trunc() >= bound {
                    self.fpsr |= 1
                } else if v != v.trunc() {
                    self.fpsr |= 16
                }
                let result = match (wide, unsigned) {
                    (true, true) => v as u64,
                    (true, false) => v as i64 as u64,
                    (false, true) => v as u32 as u64,
                    (false, false) => v as i32 as u32 as u64,
                };
                self.put(d, result);
            }
            // FP/SIMD register transfers with unsigned scaled offsets.
            _ if w & 0x3f000000 == 0x3d000000 => {
                let scale = (w >> 30) | ((w >> 21) & 4);
                if scale > 4 {
                    return Err(illegal);
                }
                let len = 1usize << scale;
                let addr = self.r[n].wrapping_add(((w >> 10 & 4095) as u64) << scale);
                let mut buf = [0; 16];
                if w >> 22 & 1 != 0 {
                    mem.read(addr, &mut buf[..len])?;
                    self.v[d] = u128::from_le_bytes(buf);
                } else {
                    mem.fetch(addr, &mut buf[..len])?;
                    mem.write(addr, &self.v[d].to_le_bytes()[..len])?;
                }
            }
            _ if matches!(w & 0xfffe_fc00, 0x1e26_0000 | 0x9e66_0000) => {
                if w >> 16 & 1 == 0 {
                    self.put(d, self.v[n] as u64 & mask)
                } else {
                    self.v[d] = (self.x(n) & mask) as u128
                }
            }
            _ if matches!(
                w & 0xbfe0_fc00,
                0x0e40_1400 | 0x0ec0_1400 | 0x2e40_1c00 | 0x2e40_3c00
            ) =>
            {
                let op = match w & 0xbfe0_fc00 {
                    0x0e40_1400 => Op::Add,
                    0x0ec0_1400 => Op::Sub,
                    0x2e40_1c00 => Op::Mul,
                    _ => Op::Div,
                };
                let width = if w & (1 << 30) != 0 { 128 } else { 64 };
                self.v[d] = self.half_math(self.v[n], self.v[m], width, op);
            }
            _ if w & 0xff20_cc00 == 0x1e20_0800 && kind != 2 => {
                let bits = if w >> 22 & 1 != 0 { 64 } else { 32 };
                let op = match w >> 12 & 3 {
                    0 => Op::Mul,
                    1 => Op::Div,
                    2 => Op::Add,
                    _ => Op::Sub,
                };
                self.v[d] = if kind == 3 {
                    self.half_math(self.v[n], self.v[m], 16, op)
                } else {
                    vector::float(self.v[n], self.v[m], bits, bits, op)
                };
            }
            _ if let Some((key, bits)) = comparison_format(w) => {
                self.v[d] = self.compare_lanes(w, n, m, key, bits)?;
            }
            _ if w & 0x9f20_0400 == 0x0e20_0400 => {
                let width = if w >> 30 & 1 != 0 { 128 } else { 64 };
                let (a, b) = (self.v[n], self.v[m]);
                let key = w & 0xbfe0_fc00;
                let bits = if w >> 22 & 1 != 0 { 64 } else { 32 };
                self.v[d] = match key {
                    0x0e20_1c00 => a & b,
                    0x0ea0_1c00 => a | b,
                    0x2e20_1c00 => a ^ b,
                    _ if key & 0x9f3f_ffff == 0x0e20_8400 => {
                        let size = 8 << (w >> 22 & 3);
                        if size == 64 && width == 64 {
                            return Err(illegal);
                        }
                        vector::lanes(
                            a,
                            b,
                            size,
                            width,
                            if w >> 29 & 1 == 0 {
                                u128::wrapping_add
                            } else {
                                u128::wrapping_sub
                            },
                        )
                    }
                    _ if bits == 64 && width == 64 => return Err(illegal),
                    _ => {
                        let op = match key & !0x0040_0000 {
                            0x0e20_d400 => Op::Add,
                            0x0ea0_d400 => Op::Sub,
                            0x2e20_dc00 => Op::Mul,
                            0x2e20_fc00 => Op::Div,
                            _ => return Err(illegal),
                        };
                        vector::float(a, b, bits, width, op)
                    }
                } & vector::low(width);
            }
            0xd4000001 => {
                self.pc = next;
                return Err(Trap::Syscall);
            }
            _ if w & 0xffe0001f == 0xd4200000 => {
                self.pc = next;
                return Err(Trap::Break);
            }
            _ if w & 0x7c000000 == 0x14000000 => {
                if wide {
                    self.r[30] = next;
                }
                next = self.pc.wrapping_add(signed(w, 26) << 2);
            }
            _ if matches!(w & 0xfffffc1f, 0xd61f0000 | 0xd63f0000 | 0xd65f0000) => {
                let target = self.x(n);
                if target & 3 != 0 {
                    return Err(Trap::Misaligned(target));
                }
                if w & 0xfffffc1f == 0xd63f0000 {
                    self.r[30] = next;
                }
                next = target;
            }
            _ if w & 0x7e00_0000 == 0x3600_0000 => {
                let bit = (w >> 26 & 32) | (w >> 19 & 31);
                if self.x(d) >> bit & 1 == u64::from(w >> 24 & 1) {
                    next = self.pc.wrapping_add(signed(w >> 5, 14) << 2);
                }
            }
            _ if w & 0xff000010 == 0x54000000 || w & 0x7e000000 == 0x34000000 => {
                let take = if w >> 24 == 0x54 {
                    self.cond(w & 15)
                } else {
                    (self.x(d) & mask == 0) == (w >> 24 & 1 == 0)
                };
                if take {
                    next = self.pc.wrapping_add(signed(w >> 5, 19) << 2);
                }
            }
            _ if w & 0x1f000000 == 0x10000000 => {
                let off = signed((w >> 5 & 0x7ffff) << 2 | (w >> 29 & 3), 21);
                self.put(
                    d,
                    if wide {
                        (self.pc & !4095).wrapping_add(off << 12)
                    } else {
                        self.pc.wrapping_add(off)
                    },
                );
            }
            _ if w & 0x1f800000 == 0x12800000 => {
                let sh = (w >> 21 & 3) * 16;
                if !wide && sh >= 32 {
                    return Err(illegal);
                }
                let v = ((w >> 5 & 65535) as u64) << sh;
                let result = match w >> 29 & 3 {
                    0 => !v,
                    2 => v,
                    3 => self.x(d) & !(65535u64 << sh) | v,
                    _ => return Err(illegal),
                };
                self.put(d, result & mask);
            }
            _ if w & 0x1f800000 == 0x11000000
                || w & 0x1f200000 == 0x0b000000
                || w & 0x1fe00000 == 0x0b200000 =>
            {
                let imm = w >> 24 & 31 == 17;
                let extended = !imm && w >> 21 & 1 != 0;
                let a = if imm || extended {
                    self.r[n]
                } else {
                    self.x(n)
                } & mask;
                let b = if imm {
                    ((w >> 10 & 4095) as u64) << ((w >> 22 & 1) * 12)
                } else if extended {
                    if count & 7 > 4 {
                        return Err(illegal);
                    }
                    (extend(self.x(m), w >> 13 & 7) << (count & 7)) & mask
                } else {
                    if kind == 3 || count >= width {
                        return Err(illegal);
                    }
                    shift(self.x(m), kind, count, wide)
                };
                let sub = w >> 30 & 1 != 0;
                let res = if sub {
                    a.wrapping_sub(b)
                } else {
                    a.wrapping_add(b)
                } & mask;
                if w >> 29 & 1 != 0 {
                    self.arithmetic_flags(a, b, res, mask, sub);
                    self.put(d, res);
                } else if imm || extended {
                    self.r[d] = res
                } else {
                    self.put(d, res)
                }
            }
            _ if w & 0x1f000000 == 0x0a000000 || w & 0x1f800000 == 0x12000000 => {
                let immediate = w >> 24 & 31 == 0x12;
                let a = self.x(n);
                let b = if immediate {
                    logical_mask(w, width)?
                } else {
                    if count >= width {
                        return Err(illegal);
                    }
                    let shifted = shift(self.x(m), kind, count, wide);
                    if w >> 21 & 1 != 0 { !shifted } else { shifted }
                };
                let result = match w >> 29 & 3 {
                    1 => a | b,
                    2 => a ^ b,
                    _ => a & b,
                } & mask;
                if w >> 29 & 3 == 3 {
                    self.flags = ((result >> (width - 1)) << 31) | (((result == 0) as u64) << 30);
                }
                if immediate && w >> 29 & 3 != 3 {
                    self.r[d] = result
                } else {
                    self.put(d, result)
                }
            }
            _ if w & 0x7fe0_0000 == 0x1b00_0000 || w & 0xff60_0000 == 0x9b20_0000 => {
                let (x, y) = (self.x(n), self.x(m));
                let product = match w >> 21 & 7 {
                    1 => (x as i32 as i64 * y as i32 as i64) as u64,
                    5 => (x as u32 as u64) * (y as u32 as u64),
                    _ => x.wrapping_mul(y),
                };
                let acc = self.x((w >> 10 & 31) as usize);
                let result = if w & 0x8000 != 0 {
                    acc.wrapping_sub(product)
                } else {
                    acc.wrapping_add(product)
                };
                self.put(d, result & mask);
            }
            _ if w & 0xff60_fc00 == 0x9b40_7c00 => {
                let (x, y) = (self.x(n), self.x(m));
                let high = if w & (1 << 23) != 0 {
                    ((u128::from(x) * u128::from(y)) >> 64) as u64
                } else {
                    ((x as i64 as i128 * y as i64 as i128) >> 64) as u64
                };
                self.put(d, high);
            }
            _ if w & 0x3f800000 == 0x39000000 || w & 0x3fa04c00 == 0x38204800 => {
                let len = 1usize << (w >> 30);
                let off = if w >> 24 & 1 != 0 {
                    (w >> 10 & 4095) as u64 * len as u64
                } else {
                    extend(self.x(m), w >> 13 & 7) << if w >> 12 & 1 != 0 { w >> 30 } else { 0 }
                };
                let addr = self.r[n].wrapping_add(off);
                if w >> 22 & 1 != 0 {
                    let mut buf = [0; 8];
                    mem.read(addr, &mut buf[..len])?;
                    self.put(d, u64::from_le_bytes(buf))
                } else {
                    mem.fetch(addr, &mut [0; 8][..len])?;
                    mem.write(addr, &self.x(d).to_le_bytes()[..len])?
                }
            }
            _ if w & 0xfe000000 == 0xa8000000 => {
                let mode = w >> 23 & 3;
                let t = (w >> 10 & 31) as usize;
                let load = w >> 22 & 1 != 0;
                if mode == 0 || (load && t == d) || (mode != 2 && n != 31 && (n == t || n == d)) {
                    return Err(illegal);
                }
                let base = self.r[n];
                let updated = base.wrapping_add(signed(w >> 15, 7) << 3);
                let addr = if mode == 1 { base } else { updated };
                let mut bytes = [0; 16];
                if load {
                    mem.read(addr, &mut bytes)?;
                    self.put(d, u64::from_le_bytes(bytes[..8].try_into().unwrap()));
                    self.put(t, u64::from_le_bytes(bytes[8..].try_into().unwrap()));
                } else {
                    bytes[..8].copy_from_slice(&self.x(d).to_le_bytes());
                    bytes[8..].copy_from_slice(&self.x(t).to_le_bytes());
                    mem.fetch(addr, &mut [0; 16])?;
                    mem.write(addr, &bytes)?;
                }
                if mode != 2 {
                    self.r[n] = updated;
                }
            }
            _ => return Err(illegal),
        }
        self.pc = next;
        Ok(())
    }
}
