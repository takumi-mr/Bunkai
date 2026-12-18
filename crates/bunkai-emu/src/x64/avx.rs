//! VEX.0F, VEX.0F38 and VEX.0F3A floating-point and integer subset. The low 128 bits alias the legacy XMM registers.
use super::*;

// Shuffle selectors are relative to each 128-bit lane. VSHUFPD consumes
// separate immediate bits for the upper and lower lanes.
fn shuffle(a: u128, b: u128, imm: u8, double: bool) -> u128 {
    if double {
        (a >> ((imm & 1) * 64) & vector::low(64)) | ((b >> ((imm >> 1 & 1) * 64)) << 64)
    } else {
        let mut out = 0;
        for i in 0..4 {
            let source = if i < 2 { a } else { b };
            let select = (imm >> (2 * i)) & 3;
            out |= ((source >> (32 * select)) & vector::low(32)) << (32 * i);
        }
        out
    }
}

pub(super) fn is_integer_lane(op: u16) -> bool {
    matches!(op, 0x164..=0x166
                        | 0x174..=0x176
                        | 0x1d4
                        | 0x1d5
                        | 0x1d8..=0x1d9
                        | 0x1dc..=0x1dd
                        | 0x1e8..=0x1e9
                        | 0x1ec..=0x1ed
                        | 0x1db
                        | 0x1df
                        | 0x1eb
                        | 0x1ef
                        | 0x1f8..=0x1fe
                        | 0x200
                        | 0x229
                        | 0x237
                        | 0x240)
}

pub(super) fn integer_lane(op: u16, a: u128, b: u128) -> u128 {
    match op {
        0x200 => {
            let table = a.to_le_bytes();
            u128::from_le_bytes(b.to_le_bytes().map(|i| {
                if i & 128 != 0 {
                    0
                } else {
                    table[(i & 15) as usize]
                }
            }))
        }
        // PADDS/PSUBS and PADDUS/PSUBUS, byte and word forms.
        0x1d8..=0x1d9 | 0x1dc..=0x1dd | 0x1e8..=0x1e9 | 0x1ec..=0x1ed => {
            let bits = 8 << (op & 1);
            let add = op & 4 != 0;
            let signed = op & 0x20 != 0;
            let sign = 1i128 << (bits - 1);
            vector::lanes(a, b, bits, 128, |x, y| {
                if signed {
                    let x = simd::signed_lane(x, bits);
                    let y = simd::signed_lane(y, bits);
                    (if add { x + y } else { x - y }).clamp(-sign, sign - 1) as u128
                } else if add {
                    (x + y).min(vector::low(bits))
                } else {
                    x.saturating_sub(y)
                }
            })
        }
        0x1db => a & b,
        0x1df => !a & b,
        0x1eb => a | b,
        0x1ef => a ^ b,
        0x1fc..=0x1fe | 0x1d4 => {
            let bits = if op == 0x1d4 { 64 } else { 8 << (op - 0x1fc) };
            vector::lanes(a, b, bits, 128, u128::wrapping_add)
        }
        0x1f8..=0x1fb => vector::lanes(a, b, 8 << (op - 0x1f8), 128, u128::wrapping_sub),
        0x1d5 | 0x240 => vector::lanes(
            a,
            b,
            if op == 0x1d5 { 16 } else { 32 },
            128,
            u128::wrapping_mul,
        ),
        0x174..=0x176 | 0x229 => {
            let bits = if op == 0x229 { 64 } else { 8 << (op - 0x174) };
            vector::lanes(a, b, bits, 128, |x, y| if x == y { u128::MAX } else { 0 })
        }
        0x164..=0x166 | 0x237 => {
            let bits = if op == 0x237 { 64 } else { 8 << (op - 0x164) };
            let sign = 1 << (bits - 1);
            vector::lanes(a, b, bits, 128, |x, y| {
                if (x ^ sign) > (y ^ sign) {
                    u128::MAX
                } else {
                    0
                }
            })
        }
        _ => unreachable!(),
    }
}

impl X64 {
    fn lane_transfer(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        op: u8,
        lhs: usize,
        w: bool,
    ) -> Result<(), Trap> {
        let bad = Trap::Illegal(d.op as u32);
        match (op, w) {
            (0x00 | 0x01, true) | (0x19 | 0x39, false) if lhs == 0 => (),
            (0x06 | 0x46 | 0x18 | 0x38, false) => (),
            _ => return Err(bad),
        }
        let mr = d.byte(mem)?;
        let reg = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, 1)?;
        let imm = d.byte(mem)?;
        // VEXTRACTF128 / VEXTRACTI128 reverse the ModRM operand direction.
        if matches!(op, 0x19 | 0x39) {
            let value = if imm & 1 == 0 {
                self.xmm[reg]
            } else {
                self.upper[reg]
            };
            match rm {
                Operand::Reg(i) => {
                    self.xmm[i] = value;
                    self.upper[i] = 0;
                }
                Operand::Addr(addr) => mem.write(addr, &value.to_le_bytes())?,
                Operand::High(_) => unreachable!(),
            }
            return Ok(());
        }
        let insert = matches!(op, 0x18 | 0x38);
        let buf = self.vector_source(mem, rm, if insert { 16 } else { 32 })?;
        let low = u128::from_le_bytes(buf[..16].try_into().unwrap());
        let high = u128::from_le_bytes(buf[16..].try_into().unwrap());
        let result = if insert {
            let mut lanes = [self.xmm[lhs], self.upper[lhs]];
            lanes[(imm & 1) as usize] = low;
            lanes
        } else if matches!(op, 0x06 | 0x46) {
            let lanes = [self.xmm[lhs], self.upper[lhs], low, high];
            [imm, imm >> 4].map(|sel| {
                if sel & 8 != 0 {
                    0
                } else {
                    lanes[(sel & 3) as usize]
                }
            })
        } else {
            // VPERMQ / VPERMPD select four qwords across the whole YMM source.
            let words = [
                low as u64,
                (low >> 64) as u64,
                high as u64,
                (high >> 64) as u64,
            ];
            let pick = |sel: u8| u128::from(words[(sel & 3) as usize]);
            [imm, imm >> 4].map(|sel| pick(sel) | pick(sel >> 2) << 64)
        };
        [self.xmm[reg], self.upper[reg]] = result;
        Ok(())
    }

    // VMASKMOVPS/PD and VPMASKMOVD/Q use the sign bit of each mask
    // element. Disabled lanes must not touch memory or trigger watchpoints.
    fn masked_move(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        mask: usize,
        width: usize,
        size: usize,
        store: bool,
    ) -> Result<(), Trap> {
        let mr = d.byte(mem)?;
        if mr >= 192 {
            return Err(Trap::Illegal(d.op.into()));
        }
        let reg = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let Operand::Addr(base) = d.operand(mem, &self.r, mr, 0)? else {
            unreachable!()
        };
        let selectors = [self.xmm[mask], self.upper[mask]];
        let active = |offset: usize| {
            let sign = (offset % 16 + size) * 8 - 1;
            selectors[offset / 16] & (1 << sign) != 0
        };
        let mut bytes = [0; 32];
        if store {
            bytes[..16].copy_from_slice(&self.xmm[reg].to_le_bytes());
            bytes[16..].copy_from_slice(&self.upper[reg].to_le_bytes());
            // Validate all selected destinations before the first write.
            for offset in (0..width).step_by(size).filter(|&i| active(i)) {
                mem.fetch(base.wrapping_add(offset as u64), &mut [0; 8][..size])?;
            }
        }
        for offset in (0..width).step_by(size).filter(|&i| active(i)) {
            let addr = base.wrapping_add(offset as u64);
            let lane = &mut bytes[offset..offset + size];
            if store {
                mem.write(addr, lane)?;
            } else {
                mem.read(addr, lane)?;
            }
        }
        if !store {
            self.xmm[reg] = u128::from_le_bytes(bytes[..16].try_into().unwrap());
            self.upper[reg] = u128::from_le_bytes(bytes[16..].try_into().unwrap());
        }
        Ok(())
    }

    pub(super) fn avx(&mut self, mem: &mut Memory, d: &mut Decoder) -> Result<(), Trap> {
        let bad = Trap::Illegal(d.op as u32);
        let first = d.byte(mem)?;
        let map = if d.op == 0xc5 { 1 } else { first & 31 };
        let control = if d.op == 0xc5 {
            d.rex = (!first >> 5) & 4;
            first
        } else {
            if !matches!(map, 1..=3) {
                return Err(bad);
            }
            d.rex = !first >> 5;
            d.byte(mem)?
        };
        let lhs = (!control >> 3 & 15) as usize;
        let wide = control & 4 != 0;
        let pp = control & 3;
        let scalar = pp >= 2;
        let bits = if pp & 1 != 0 { 64 } else { 32 };
        let op = d.byte(mem)?;
        if map == 2 && pp == 0 && matches!(op, 0xf2 | 0xf3 | 0xf7) {
            if wide {
                return Err(bad);
            }
            return self.bmi1(mem, d, op, control);
        }
        if matches!(
            (map, op, pp),
            (2, 0xf5, 0 | 2 | 3) | (2, 0xf6, 3) | (2, 0xf7, 1..=3) | (3, 0xf0, 3)
        ) {
            if wide || (op == 0xf0 && lhs != 0) {
                return Err(bad);
            }
            return self.bmi2(mem, d, op, control);
        }
        if map == 2 && matches!(op, 0x0e | 0x0f | 0x17) {
            if pp != 1 || lhs != 0 || (op != 0x17 && control & 128 != 0) {
                return Err(bad);
            }
            return self.vector_test(mem, d, op, wide);
        }
        if map == 2 && pp == 1 && matches!(op, 0x2c..=0x2f | 0x8c | 0x8e) {
            let w = control & 128 != 0;
            let qword = if op < 0x80 {
                if w {
                    return Err(bad);
                }
                op & 1 != 0
            } else {
                w
            };
            return self.masked_move(
                mem,
                d,
                lhs,
                if wide { 32 } else { 16 },
                if qword { 8 } else { 4 },
                op & 2 != 0,
            );
        }
        if matches!((map,op),(1,0xc4|0xc5)|(3,0x14..=0x17|0x20..=0x22)) {
            if wide || pp != 1 || (matches!(op, 0xc5 | 0x14..=0x17) && lhs != 0) {
                return Err(bad);
            }
            if map == 3 && control & 128 != 0 {
                if !matches!(op, 0x16 | 0x22) {
                    return Err(bad);
                }
                d.rex |= 8;
            }
            return self.element_transfer(mem, d, op, Some(lhs));
        }
        if map == 2 && pp == 1 && control & 128 == 0 {
            let bytes = match op {
                0x78 => 1,
                0x79 => 2,
                0x18 | 0x58 => 4,
                0x59 => 8,
                0x19 if wide => 8,
                0x1a | 0x5a if wide => 16,
                0x16 | 0x36 if wide => 32,
                _ => 0,
            };
            if bytes != 0 {
                if bytes != 32 && lhs != 0 {
                    return Err(bad);
                }
                let mr = d.byte(mem)?;
                if bytes == 16 && mr >= 192 {
                    return Err(bad);
                }
                let dst = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
                let rm = d.operand(mem, &self.r, mr, 0)?;
                let data = self.vector_source(mem, rm, bytes)?;
                let result = if bytes == 32 {
                    // VPERMD and VPERMPS index all eight words, even across 128-bit halves.
                    [self.xmm[lhs], self.upper[lhs]].map(|indices| {
                        vector::lanes(indices, 0, 32, 128, |index, _| {
                            let at = 4 * (index as usize & 7);
                            u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as u128
                        })
                    })
                } else {
                    let value = u128::from_le_bytes(data[..16].try_into().unwrap());
                    let repeated = vector::lanes(0, 0, bytes * 8, 128, |_, _| value);
                    [repeated, if wide { repeated } else { 0 }]
                };
                [self.xmm[dst], self.upper[dst]] = result;
                return Ok(());
            }
        }
        if map == 1 && op == 0xc2 {
            d.prefix = [0, 0x66, 0xf3, 0xf2][pp as usize];
            return self.fp_compare(mem, d, Some((lhs, wide && !scalar)));
        }
        if map == 3 {
            if !wide || pp != 1 {
                return Err(bad);
            }
            return self.lane_transfer(mem, d, op, lhs, control & 128 != 0);
        }
        if map == 1
            && ((scalar && matches!(op, 0x2a | 0x2c | 0x2d | 0x5a))
                || (!scalar && matches!(op, 0x2e | 0x2f)))
        {
            // Conversions to XMM merge the remaining low lane from VEX.vvvv.
            // Integer destinations and flag comparisons reserve that field.
            if matches!(op, 0x2c..=0x2f) && lhs != 0 {
                return Err(bad);
            }
            d.prefix = [0, 0x66, 0xf3, 0xf2][pp as usize];
            if d.op == 0xc4 && control & 128 != 0 {
                d.rex |= 8;
            }
            return self.scalar_fp(mem, d, op, Some(lhs));
        }
        if map == 1 && matches!(op, 0x5a | 0x5b | 0xe6) {
            if lhs != 0 {
                return Err(bad);
            }
            return self.packed_convert(mem, d, op, pp, Some(wide));
        }
        let key = (map as u16) << 8 | op as u16;
        // Immediate shifts put the destination in VEX.vvvv, not ModRM.reg.
        if pp == 1 && matches!(key, 0x171..=0x173) {
            let mr = d.byte(mem)?;
            if mr < 192 {
                return Err(bad);
            }
            let src = (mr & 7 | (d.rex & 1) << 3) as usize;
            let count = d.byte(mem)?;
            let shift = |v| simd::shift_immediate(v, op, mr >> 3 & 7, count).ok_or(bad);
            let lo = shift(self.xmm[src])?;
            let hi = if wide { shift(self.upper[src])? } else { 0 };
            self.xmm[lhs] = lo;
            self.upper[lhs] = hi;
            return Ok(());
        }
        if pp == 1 && matches!(key,0x1d1..=0x1d3 | 0x1e1..=0x1e2 | 0x1f1..=0x1f3 | 0x245..=0x247) {
            let variable = map == 2;
            let qword = variable && control & 128 != 0;
            if qword && op == 0x46 {
                return Err(bad);
            }
            let mr = d.byte(mem)?;
            let dest = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
            let rm = d.operand(mem, &self.r, mr, 0)?;
            // Uniform counts come from the low qword of an XMM/m128 operand, even for YMM.
            let buf = self.vector_source(mem, rm, if variable && wide { 32 } else { 16 })?;
            let kind = match key {
                0x1d1..=0x1d3 | 0x245 => 2,
                0x1e1..=0x1e2 | 0x246 => 4,
                _ => 6,
            };
            let shift = |v, offset| {
                if variable {
                    let counts = u128::from_le_bytes(buf[offset..offset + 16].try_into().unwrap());
                    let bits = if qword { 64 } else { 32 };
                    vector::lanes(v, counts, bits, 128, |x, c| {
                        simd::shift_element(x, bits, c, kind)
                    })
                } else {
                    let count = u64::from_le_bytes(buf[..8].try_into().unwrap());
                    simd::shift_lanes(v, 16 << ((op & 3) - 1), count, kind)
                }
            };
            let lo = shift(self.xmm[lhs], 0);
            let hi = if wide { shift(self.upper[lhs], 16) } else { 0 };
            self.xmm[dest] = lo;
            self.upper[dest] = hi;
            return Ok(());
        }
        let shuffle_fp = key == 0x1c6 && pp <= 1;
        let shuffle_dwords = key == 0x170 && pp == 1 && lhs == 0;
        let integer = pp == 1 && is_integer_lane(key);
        if shuffle_fp || shuffle_dwords || integer {
            let mr = d.byte(mem)?;
            let dest = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
            let rm = d.operand(mem, &self.r, mr, u64::from(!integer))?;
            let imm = if integer { 0 } else { d.byte(mem)? };
            let buf = self.vector_source(mem, rm, if wide { 32 } else { 16 })?;
            let lane = |a, bytes: &[u8], high: bool| {
                let b = u128::from_le_bytes(bytes.try_into().unwrap());
                if integer {
                    integer_lane(key, a, b)
                } else if shuffle_dwords {
                    shuffle(b, b, imm, false)
                } else {
                    shuffle(a, b, if high && pp == 1 { imm >> 2 } else { imm }, pp == 1)
                }
            };
            let lo = lane(self.xmm[lhs], &buf[..16], false);
            let hi = if wide {
                lane(self.upper[lhs], &buf[16..], true)
            } else {
                0
            };
            self.xmm[dest] = lo;
            self.upper[dest] = hi;
            return Ok(());
        }
        if map != 1 {
            return Err(bad);
        }
        if op == 0x77 && lhs == 0 && pp == 0 {
            self.upper.fill(0);
            if wide {
                self.xmm.fill(0);
            }
            return Ok(());
        }
        let mov = matches!(op, 0x10 | 0x11 | 0x28 | 0x29);
        if !mov && !matches!(op, 0x54..=0x59 | 0x5c | 0x5e) {
            return Err(bad);
        }
        if scalar && (wide || matches!(op, 0x28 | 0x29 | 0x54..=0x57)) {
            return Err(bad);
        }
        let mr = d.byte(mem)?;
        if mov && (!scalar || mr < 192) && lhs != 0 {
            return Err(bad);
        }
        let reg = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, 0)?;
        let bytes = if scalar {
            bits / 8
        } else if wide {
            32
        } else {
            16
        };
        if let Operand::Addr(addr) = rm
            && matches!(op, 0x28 | 0x29)
            && addr % bytes as u64 != 0
        {
            return Err(Trap::Misaligned(addr));
        }
        let store = matches!(op, 0x11 | 0x29);
        let (dest, b, hi) = match rm {
            Operand::Addr(addr) => {
                let mut buf = [0; 32];
                if store {
                    mem.fetch(addr, &mut buf[..bytes])?;
                    buf[..16].copy_from_slice(&self.xmm[reg].to_le_bytes());
                    buf[16..].copy_from_slice(&self.upper[reg].to_le_bytes());
                    mem.write(addr, &buf[..bytes])?;
                    return Ok(());
                }
                mem.read(addr, &mut buf[..bytes])?;
                (
                    reg,
                    u128::from_le_bytes(buf[..16].try_into().unwrap()),
                    u128::from_le_bytes(buf[16..].try_into().unwrap()),
                )
            }
            Operand::Reg(i) => {
                let (dst, src) = if store { (i, reg) } else { (reg, i) };
                (dst, self.xmm[src], self.upper[src])
            }
            Operand::High(_) => unreachable!(),
        };
        let a = self.xmm[lhs];
        let low = if mov {
            if scalar && mr >= 192 {
                let mask = vector::low(bits);
                a & !mask | b & mask
            } else {
                b
            }
        } else {
            binary(op, a, b, bits, if scalar { bits } else { 128 })
        };
        let high = if !wide {
            0
        } else if mov {
            hi
        } else {
            binary(op, self.upper[lhs], hi, bits, 128)
        };
        self.xmm[dest] = low;
        self.upper[dest] = high;
        Ok(())
    }
}
