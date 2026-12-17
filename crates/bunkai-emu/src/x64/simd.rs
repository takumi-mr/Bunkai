//! SSE integer and shuffle instructions (the forms without VEX).
use super::*;

fn pick(v: u128, bits: usize, i: usize) -> u128 {
    v >> (bits * i) & vector::low(bits)
}

// PUNPCKL* / PUNPCKH*: elements of one half of both sources, alternating.
fn unpack(a: u128, b: u128, bits: usize, high: bool) -> u128 {
    let n = 64 / bits;
    let base = if high { n } else { 0 };
    (0..n).fold(0, |out, i| {
        out | pick(a, bits, base + i) << (2 * i * bits)
            | pick(b, bits, base + i) << ((2 * i + 1) * bits)
    })
}

pub(super) fn signed_lane(v: u128, bits: usize) -> i128 {
    (v << (128 - bits)) as i128 >> (128 - bits)
}

// PACKSS* / PACKUS*: halve the width of each element, saturating.
fn pack(a: u128, b: u128, bits: usize, unsigned: bool) -> u128 {
    let half = bits / 2;
    let (min, max) = if unsigned {
        (0, (1i128 << half) - 1)
    } else {
        (-(1i128 << (half - 1)), (1i128 << (half - 1)) - 1)
    };
    let n = 128 / bits;
    (0..2 * n).fold(0, |out, i| {
        let v = if i < n {
            pick(a, bits, i)
        } else {
            pick(b, bits, i - n)
        };
        out | (signed_lane(v, bits).clamp(min, max) as u128 & vector::low(half)) << (i * half)
    })
}

pub(super) fn shift_element(x: u128, bits: usize, count: u128, kind: u8) -> u128 {
    match kind {
        4 => (signed_lane(x, bits) >> count.min((bits - 1) as u128)) as u128,
        _ if count >= bits as u128 => 0,
        2 => x >> count,
        6 => x << count,
        _ => unreachable!(),
    }
}

pub(super) fn shift_lanes(v: u128, bits: usize, count: u64, kind: u8) -> u128 {
    vector::lanes(v, 0, bits, 128, |x, _| {
        shift_element(x, bits, count.into(), kind)
    })
}

pub(super) fn shift_immediate(v: u128, code: u8, kind: u8, count: u8) -> Option<u128> {
    let bits = u32::from(count) * 8;
    Some(match (code, kind) {
        (0x73, 3) => v.checked_shr(bits).unwrap_or(0),
        (0x73, 7) => v.checked_shl(bits).unwrap_or(0),
        (0x71 | 0x72, 2 | 4 | 6) | (0x73, 2 | 6) => {
            shift_lanes(v, 16 << (code - 0x71), count.into(), kind)
        }
        _ => return None,
    })
}

impl X64 {
    pub(super) fn vector_test(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        op: u8,
        wide: bool,
    ) -> Result<(), Trap> {
        let mr = d.byte(mem)?;
        let reg = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, 0)?;
        let len = if wide { 32 } else { 16 };
        let data = self.vector_source(mem, rm, len)?;
        // VTESTPS/PD reduce only the sign bits. PTEST/VPTEST reduce all bits.
        let mask = match op {
            0x0e => 0x80000000_80000000_80000000_80000000u128,
            0x0f => 0x8000000000000000_8000000000000000,
            _ => u128::MAX,
        };
        let mut flags = ZF | CF;
        for (a, bytes) in [self.xmm[reg], self.upper[reg]]
            .into_iter()
            .zip(data[..len].as_chunks::<16>().0)
        {
            let b = u128::from_le_bytes(*bytes) & mask;
            if a & b != 0 {
                flags &= !ZF;
            }
            if !a & b != 0 {
                flags &= !CF;
            }
        }
        self.r[FLAGS] = (self.r[FLAGS] & !(CF | PF | AF | ZF | SF | OF)) | flags;
        Ok(())
    }

    pub(super) fn element_transfer(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        op: u8,
        merge: Option<usize>,
    ) -> Result<(), Trap> {
        let size = match op {
            0x14 | 0x20 => 1,
            0xc4 | 0xc5 | 0x15 => 2,
            0x16 | 0x22 if d.rex & 8 != 0 => 8,
            _ => 4,
        };
        let mr = d.byte(mem)?;
        let reg = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, 1)?;
        let imm = d.byte(mem)? as usize;
        let bits = size * 8;
        let lane = imm & (16 / size - 1);
        let source = self.xmm[merge.unwrap_or(reg)];
        match op {
            // The original PEXTRW encoding places the vector source in r/m.
            0xc5 => {
                let Operand::Reg(src) = rm else {
                    return Err(Trap::Illegal(op.into()));
                };
                self.r[reg] = pick(self.xmm[src], bits, lane) as u64;
            }
            0x14..=0x17 => {
                let value = pick(self.xmm[reg], bits, lane) as u64;
                let width = if matches!(rm, Operand::Reg(_)) {
                    size.max(4)
                } else {
                    size
                };
                self.write(mem, rm, width, value)?;
            }
            0x21 => {
                // INSERTPS selects the source only for a register operand.
                let value = match rm {
                    Operand::Reg(i) => pick(self.xmm[i], 32, imm >> 6),
                    _ => self.read(mem, &rm, 4)? as u128,
                };
                let shift = 32 * ((imm >> 4) & 3);
                let mut out = (source & !(vector::low(32) << shift)) | value << shift;
                for i in 0..4 {
                    if imm & (1 << i) != 0 {
                        out &= !(vector::low(32) << (32 * i));
                    }
                }
                self.xmm[reg] = out;
            }
            _ => {
                let value = self.read(mem, &rm, size)? as u128;
                let shift = bits * lane;
                self.xmm[reg] = (source & !(vector::low(bits) << shift)) | value << shift;
            }
        }
        if merge.is_some() && matches!(op, 0xc4 | 0x20..=0x22) {
            self.upper[reg] = 0;
        }
        Ok(())
    }

    /// Whether the 0F opcode with this mandatory prefix is one of [`X64::simd`].
    pub(super) fn is_simd(code: u8, prefix: u8) -> bool {
        match code {
            0x12 | 0x13 | 0x14..=0x17 | 0xc6 | 0x50 => matches!(prefix, 0 | 0x66),
            0x6f | 0x7f => matches!(prefix, 0x66 | 0xf3),
            0x7e => matches!(prefix, 0x66 | 0xf3),
            0x70 => matches!(prefix, 0x66 | 0xf2 | 0xf3),
            0x38 | 0x60..=0x6e | 0x71..=0x76 | 0xd1..=0xdf => prefix == 0x66,
            0xe1 | 0xe2 | 0xe8..=0xef | 0xf1..=0xf4 | 0xf8..=0xfe => prefix == 0x66,
            _ => false,
        }
    }

    pub(super) fn simd(&mut self, mem: &mut Memory, d: &mut Decoder, code: u8) -> Result<(), Trap> {
        let bad = Trap::Illegal(0x0f00 | u32::from(code));
        // 0F 38 is a second opcode byte; only the forms shared with AVX2 are here.
        let code38 = if code == 0x38 {
            Some(d.byte(mem)?)
        } else {
            None
        };
        if code38 == Some(0x17) {
            return self.vector_test(mem, d, 0x17, false);
        }
        if code38.is_some_and(|c| !matches!(c, 0x00 | 0x29 | 0x37 | 0x40)) {
            return Err(bad);
        }
        let mr = d.byte(mem)?;
        let reg = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let tail = u64::from(matches!(code, 0x70..=0x73 | 0xc6));
        let rm = d.operand(mem, &self.r, mr, tail)?;
        let a = self.xmm[reg];
        let wide = d.rex & 8 != 0;
        let source =
            |x: &Self, mem: &mut Memory, rm: &Operand, bytes: usize| -> Result<u128, Trap> {
                Ok(match *rm {
                    Operand::Reg(i) => x.xmm[i],
                    Operand::Addr(addr) => {
                        let mut buf = [0; 16];
                        mem.read(addr, &mut buf[..bytes])?;
                        u128::from_le_bytes(buf)
                    }
                    Operand::High(_) => unreachable!(),
                })
            };
        let store = |x: &mut Self,
                     mem: &mut Memory,
                     rm: &Operand,
                     bytes: usize,
                     v: u128|
         -> Result<(), Trap> {
            match *rm {
                // a register destination of a partial move gets zeros above it
                Operand::Reg(i) => x.xmm[i] = v & vector::low(bytes * 8),
                Operand::Addr(addr) => {
                    mem.fetch(addr, &mut [0; 16][..bytes])?;
                    mem.write(addr, &v.to_le_bytes()[..bytes])?;
                }
                Operand::High(_) => unreachable!(),
            }
            Ok(())
        };
        let misaligned = |rm: &Operand| match *rm {
            Operand::Addr(addr) if d.prefix == 0x66 && addr & 15 != 0 => {
                Err(Trap::Misaligned(addr))
            }
            _ => Ok(()),
        };
        match code {
            0x6f => {
                misaligned(&rm)?;
                self.xmm[reg] = source(self, mem, &rm, 16)?;
            }
            0x7f => {
                misaligned(&rm)?;
                store(self, mem, &rm, 16, a)?;
            }
            0x6e => {
                let size = if wide { 8 } else { 4 };
                self.xmm[reg] = self.read(mem, &rm, size)?.into();
            }
            0x7e if d.prefix == 0x66 => {
                let size = if wide { 8 } else { 4 };
                self.write(mem, rm, size, a as u64)?;
            }
            0x7e => self.xmm[reg] = source(self, mem, &rm, 8)? & vector::low(64),
            0xd6 => store(self, mem, &rm, 8, a)?,
            // MOVLPS / MOVHLPS, MOVHPS / MOVLHPS and their double forms
            0x12 | 0x16 => {
                let v = source(self, mem, &rm, 8)?;
                let from_register = matches!(rm, Operand::Reg(_));
                if from_register && d.prefix != 0 {
                    return Err(bad);
                }
                self.xmm[reg] = if code == 0x12 {
                    let v = if from_register { v >> 64 } else { v };
                    a & !vector::low(64) | v & vector::low(64)
                } else {
                    a & vector::low(64) | v << 64
                };
            }
            0x13 | 0x17 => {
                if matches!(rm, Operand::Reg(_)) {
                    return Err(bad);
                }
                store(self, mem, &rm, 8, if code == 0x17 { a >> 64 } else { a })?;
            }
            0xd7 | 0x50 => {
                let Operand::Reg(i) = rm else { return Err(bad) };
                let bits = match (code, d.prefix) {
                    (0xd7, _) => 8,
                    (_, 0) => 32,
                    _ => 64,
                };
                let v = self.xmm[i];
                self.r[reg] = (0..128 / bits).fold(0, |out, n| {
                    out | ((v >> (n * bits + bits - 1) & 1) as u64) << n
                });
            }
            0x71..=0x73 => {
                let Operand::Reg(i) = rm else { return Err(bad) };
                let count = d.byte(mem)?;
                let kind = mr >> 3 & 7;
                self.xmm[i] = shift_immediate(self.xmm[i], code, kind, count).ok_or(bad)?;
            }
            0x70 => {
                let v = source(self, mem, &rm, 16)?;
                let imm = d.byte(mem)? as usize;
                let select = |i: usize| imm >> (2 * i) & 3;
                self.xmm[reg] = match d.prefix {
                    0x66 => (0..4).fold(0, |out, i| out | pick(v, 32, select(i)) << (32 * i)),
                    // PSHUFLW shuffles the low four words, PSHUFHW the high four
                    p => {
                        let base = if p == 0xf2 { 0 } else { 4 };
                        (0..4).fold(v & !(vector::low(64) << (16 * base)), |out, i| {
                            out | pick(v, 16, base + select(i)) << (16 * (base + i))
                        })
                    }
                };
            }
            0xc6 => {
                let b = source(self, mem, &rm, 16)?;
                let imm = d.byte(mem)? as usize;
                self.xmm[reg] = if d.prefix == 0x66 {
                    pick(a, 64, imm & 1) | pick(b, 64, imm >> 1 & 1) << 64
                } else {
                    (0..4).fold(0, |out, i| {
                        let from = if i < 2 { a } else { b };
                        out | pick(from, 32, imm >> (2 * i) & 3) << (32 * i)
                    })
                };
            }
            _ => {
                let b = source(self, mem, &rm, 16)?;
                self.xmm[reg] =
                    match code38.map_or(u16::from(code) | 0x100, |c| u16::from(c) | 0x200) {
                        // UNPCKLPS / UNPCKHPS and, with 66, the double forms
                        0x114 | 0x115 => {
                            let bits = if d.prefix == 0x66 { 64 } else { 32 };
                            unpack(a, b, bits, code == 0x15)
                        }
                        0x160..=0x162 => unpack(a, b, 8 << (code - 0x60), false),
                        0x168..=0x16a => unpack(a, b, 8 << (code - 0x68), true),
                        0x16c => unpack(a, b, 64, false),
                        0x16d => unpack(a, b, 64, true),
                        0x163 => pack(a, b, 16, false),
                        0x167 => pack(a, b, 16, true),
                        0x16b => pack(a, b, 32, false),
                        0x1d1..=0x1d3 => shift_lanes(a, 16 << (code - 0xd1), b as u64, 2),
                        0x1e1 | 0x1e2 => shift_lanes(a, 16 << (code - 0xe1), b as u64, 4),
                        0x1f1..=0x1f3 => shift_lanes(a, 16 << (code - 0xf1), b as u64, 6),
                        0x1da => vector::lanes(a, b, 8, 128, |x, y| x.min(y)),
                        0x1de => vector::lanes(a, b, 8, 128, |x, y| x.max(y)),
                        0x1ea => vector::lanes(a, b, 16, 128, |x, y| {
                            if signed_lane(x, 16) < signed_lane(y, 16) {
                                x
                            } else {
                                y
                            }
                        }),
                        0x1ee => vector::lanes(a, b, 16, 128, |x, y| {
                            if signed_lane(x, 16) > signed_lane(y, 16) {
                                x
                            } else {
                                y
                            }
                        }),
                        0x1f4 => vector::lanes(a, b, 64, 128, |x, y| {
                            (x & vector::low(32)) * (y & vector::low(32))
                        }),
                        op if super::avx::is_integer_lane(op) => super::avx::integer_lane(op, a, b),
                        _ => return Err(bad),
                    };
            }
        }
        Ok(())
    }
}
