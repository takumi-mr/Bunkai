//! Integer instructions that compilers emit all the time: unary and test groups,
//! exchanges, bit scans and the string operations.
use super::*;

pub(super) const DF: u64 = 1024;

impl X64 {
    fn modrm_reg(d: &Decoder, mr: u8) -> usize {
        (mr >> 3 & 7 | (d.rex & 4) << 1) as usize
    }

    pub(super) fn adx(&mut self, mem: &mut Memory, d: &mut Decoder) -> Result<(), Trap> {
        // 66 selects ADCX, not a 16-bit operand. ADOX uses OF as a second
        // independent unsigned carry chain.
        let size = if d.rex & 8 != 0 { 8 } else { 4 };
        let flag = if d.prefix == 0x66 { CF } else { OF };
        let mr = d.byte(mem)?;
        let dst = Self::modrm_reg(d, mr);
        let src = d.operand(mem, &self.r, mr, 0)?;
        let a = self.r[dst] & mask(size);
        let b = self.read(mem, &src, size)?;
        let sum = u128::from(a) + u128::from(b) + u128::from(self.r[FLAGS] & flag != 0);
        self.write(mem, Operand::Reg(dst), size, sum as u64)?;
        self.r[FLAGS] &= !flag;
        if sum > u128::from(mask(size)) {
            self.r[FLAGS] |= flag;
        }
        Ok(())
    }

    pub(super) fn crc32(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        size: usize,
    ) -> Result<(), Trap> {
        let bytes = if d.byte(mem)? == 0xf0 { 1 } else { size };
        let mr = d.byte(mem)?;
        let dst = Self::modrm_reg(d, mr);
        let src = d.sized_operand(mem, &self.r, mr, 0, bytes)?;
        let data = self.read(mem, &src, bytes)?;
        let mut crc = self.r[dst] as u32;
        // Reflected Castagnoli polynomial. The instruction neither seeds
        // nor complements the accumulator, and consumes low bytes first.
        for byte in &data.to_le_bytes()[..bytes] {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ if crc & 1 != 0 { 0x82f6_3b78 } else { 0 };
            }
        }
        self.r[dst] = u64::from(crc);
        Ok(())
    }

    // INC and DEC set the flags of ADD / SUB 1, but keep CF.
    fn step_by_one(&mut self, v: u64, size: usize, down: bool) -> u64 {
        let carry = self.r[FLAGS] & CF;
        let out = self.alu(if down { 5 } else { 0 }, v, 1, size);
        self.r[FLAGS] = self.r[FLAGS] & !CF | carry;
        out
    }

    /// F6 / F7: TEST with an immediate, NOT, NEG, MUL, IMUL, DIV, IDIV.
    pub(super) fn group3(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        size: usize,
    ) -> Result<(), Trap> {
        let size = if d.op == 0xf6 { 1 } else { size };
        let mr = d.byte(mem)?;
        let kind = mr >> 3 & 7;
        let tail = if kind < 2 { size.min(4) as u64 } else { 0 };
        let dst = d.sized_operand(mem, &self.r, mr, tail, size)?;
        let v = self.read(mem, &dst, size)?;
        match kind {
            0 | 1 => {
                let imm = signed(d.immediate(mem, size.min(4))?, size.min(4)) as u64;
                self.alu(4, v, imm, size);
            }
            2 => self.write(mem, dst, size, !v)?,
            3 => {
                let out = self.alu(5, 0, v, size);
                self.write(mem, dst, size, out)?;
            }
            _ => self.implicit_pair(mem, kind, size, v)?,
        }
        Ok(())
    }

    /// FE / FF: INC, DEC, and for FF the indirect CALL / JMP and PUSH.
    pub(super) fn group5(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        size: usize,
    ) -> Result<(), Trap> {
        let bad = Trap::Illegal(d.op as u32);
        let size = if d.op == 0xfe { 1 } else { size };
        let mr = d.byte(mem)?;
        match mr >> 3 & 7 {
            kind @ (0 | 1) => {
                let dst = d.sized_operand(mem, &self.r, mr, 0, size)?;
                let v = self.read(mem, &dst, size)?;
                let out = self.step_by_one(v, size, kind == 1);
                self.write(mem, dst, size, out)?;
            }
            kind @ (2 | 4 | 6) if d.op == 0xff => {
                let src = d.operand(mem, &self.r, mr, 0)?;
                let v = self.read(mem, &src, 8)?;
                match kind {
                    6 => self.push(mem, v)?,
                    _ => {
                        if kind == 2 {
                            self.push(mem, d.next)?;
                        }
                        d.next = v;
                    }
                }
            }
            _ => return Err(bad),
        }
        Ok(())
    }

    /// 86 / 87 and the 0F forms CMPXCHG (B0 / B1) and XADD (C0 / C1).
    pub(super) fn exchange(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        code: u8,
        size: usize,
    ) -> Result<(), Trap> {
        let size = if code & 1 == 0 { 1 } else { size };
        let mr = d.byte(mem)?;
        let i = Self::modrm_reg(d, mr);
        let dst = d.sized_operand(mem, &self.r, mr, 0, size)?;
        let old = self.read(mem, &dst, size)?;
        let source = self.read(mem, &d.register(i, size), size)?;
        match code {
            0x86 | 0x87 => {
                self.write(mem, dst, size, source)?;
                self.write(mem, d.register(i, size), size, old)?;
            }
            0xb0 | 0xb1 => {
                let expected = self.r[0] & mask(size);
                let equal = expected == old;
                // Memory is written either way, as the processor does; a register that
                // does not match is left alone (a 32-bit write would clear its high half).
                if equal {
                    self.write(mem, dst, size, source)?;
                } else if matches!(dst, Operand::Addr(_)) {
                    self.write(mem, dst, size, old)?;
                }
                self.alu(7, expected, old, size);
                if !equal {
                    self.write(mem, Operand::Reg(0), size, old)?;
                }
            }
            _ => {
                let sum = self.alu(0, old, source, size);
                self.write(mem, d.register(i, size), size, old)?;
                self.write(mem, dst, size, sum)?;
            }
        }
        Ok(())
    }

    /// 0F BC / BD (BSF, BSR; TZCNT, LZCNT with F3) and F3 0F B8 (POPCNT).
    pub(super) fn bit_scan(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        code: u8,
        size: usize,
    ) -> Result<(), Trap> {
        let mr = d.byte(mem)?;
        let dst = Self::modrm_reg(d, mr);
        let src = d.operand(mem, &self.r, mr, 0)?;
        let v = self.read(mem, &src, size)?;
        let bits = size as u32 * 8;
        let counting = d.prefix == 0xf3;
        let (result, carry, zero) = match (code, counting) {
            (0xb8, true) => (Some(v.count_ones()), false, v == 0),
            (0xbc, true) => {
                let n = v.trailing_zeros().min(bits);
                (Some(n), v == 0, n == 0)
            }
            (0xbd, true) => {
                let n = v.leading_zeros() - (64 - bits);
                (Some(n), v == 0, n == 0)
            }
            // A zero source leaves the destination as it was.
            (0xbc, false) => ((v != 0).then(|| v.trailing_zeros()), false, v == 0),
            (0xbd, false) => ((v != 0).then(|| 63 - v.leading_zeros()), false, v == 0),
            _ => return Err(Trap::Illegal(code as u32)),
        };
        if let Some(n) = result {
            self.write(mem, Operand::Reg(dst), size, n.into())?;
        }
        self.r[FLAGS] &= !(CF | PF | AF | ZF | SF | OF);
        self.r[FLAGS] |= (u64::from(carry) * CF) | (u64::from(zero) * ZF);
        Ok(())
    }

    /// MOVS, CMPS, STOS, LODS, SCAS. A repeated one runs one element per step and
    /// stays at the instruction until it is done, so a long one obeys the run limit.
    pub(super) fn string(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        size: usize,
    ) -> Result<(), Trap> {
        let size = if d.op & 1 == 0 { 1 } else { size };
        let repeat = matches!(d.prefix, 0xf2 | 0xf3);
        if repeat && self.r[1] == 0 {
            return Ok(());
        }
        let step = if self.r[FLAGS] & DF == 0 {
            size as u64
        } else {
            (size as u64).wrapping_neg()
        };
        let source = Operand::Addr(self.r[6].wrapping_add(d.segment));
        let target = Operand::Addr(self.r[7]);
        let (mut si, mut di, mut compares) = (false, false, false);
        match d.op & !1 {
            0xa4 => {
                let v = self.read(mem, &source, size)?;
                self.write(mem, target, size, v)?;
                (si, di) = (true, true);
            }
            0xa6 => {
                let a = self.read(mem, &source, size)?;
                let b = self.read(mem, &target, size)?;
                self.alu(7, a, b, size);
                (si, di, compares) = (true, true, true);
            }
            0xaa => {
                self.write(mem, target, size, self.r[0])?;
                di = true;
            }
            0xac => {
                let v = self.read(mem, &source, size)?;
                self.write(mem, Operand::Reg(0), size, v)?;
                si = true;
            }
            _ => {
                let b = self.read(mem, &target, size)?;
                self.alu(7, self.r[0], b, size);
                (di, compares) = (true, true);
            }
        }
        if si {
            self.r[6] = self.r[6].wrapping_add(step);
        }
        if di {
            self.r[7] = self.r[7].wrapping_add(step);
        }
        if repeat {
            self.r[1] -= 1;
            // F3 goes on while equal, F2 while different
            let stop = compares && (self.r[FLAGS] & ZF != 0) != (d.prefix == 0xf3);
            if self.r[1] != 0 && !stop {
                d.next = self.pc;
            }
        }
        Ok(())
    }
}
