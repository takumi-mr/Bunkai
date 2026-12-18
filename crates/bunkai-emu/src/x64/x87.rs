//! Contiguous logical x87 stack with binary64 precision (ADR-0055).
use super::*;

pub(super) struct Stack {
    pub(super) st: [u64; 8],
    pub(super) depth: usize,
    pub(super) control: u16,
    pub(super) status: u16,
}

impl Default for Stack {
    fn default() -> Self {
        Self {
            st: [0; 8],
            depth: 0,
            control: 0x037f,
            status: 0,
        }
    }
}
impl Stack {
    pub(super) fn status_word(&self) -> u16 {
        self.status | (((8 - self.depth) & 7) as u16) << 11
    }
    fn round(&self, v: f64) -> f64 {
        match self.control >> 10 & 3 {
            0 => v.round_ties_even(),
            1 => v.floor(),
            2 => v.ceil(),
            _ => v.trunc(),
        }
    }
    fn integer(&self, size: usize, truncate: bool) -> (u64, u16) {
        let v = f64::from_bits(self.st[0]);
        let rounded = if truncate { v.trunc() } else { self.round(v) };
        let indefinite = 1u64 << (size * 8 - 1);
        let bound = indefinite as f64;
        if !(-bound..bound).contains(&rounded) {
            return (indefinite, 1);
        }
        (rounded as i64 as u64, if rounded != v { 32 } else { 0 })
    }

    fn push(&mut self, bits: u64) {
        self.st.rotate_right(1);
        self.st[0] = bits;
        self.depth += 1;
    }
    fn pop(&mut self) {
        self.st.rotate_left(1);
        self.st[7] = 0;
        self.depth -= 1;
    }
}

fn arithmetic(kind: u8, a: u64, b: u64) -> u64 {
    let (a, b) = (f64::from_bits(a), f64::from_bits(b));
    match kind {
        0 => a + b,
        1 => a * b,
        4 => a - b,
        5 => b - a,
        6 => a / b,
        7 => b / a,
        _ => unreachable!(),
    }
    .to_bits()
}

impl X64 {
    fn x87_compare(
        &mut self,
        rhs: u64,
        quiet: bool,
        integer_flags: bool,
        pops: usize,
        bad: Trap,
    ) -> Result<(), Trap> {
        let lhs = self.fpu.st[0];
        let cmp = f64::from_bits(lhs).partial_cmp(&f64::from_bits(rhs));
        if cmp.is_none()
            && (!quiet || vector::signaling_nan(lhs, true) || vector::signaling_nan(rhs, true))
        {
            // Follow the existing x87 convention for unmasked exceptions.
            if self.fpu.control & 1 == 0 {
                return Err(bad);
            }
            self.fpu.status |= 1;
        }
        use std::cmp::Ordering::*;
        let flags = match cmp {
            Some(Greater) => 0,
            Some(Less) => CF,
            Some(Equal) => ZF,
            None => CF | PF | ZF,
        };
        self.fpu.status &= !(1 << 9);
        if integer_flags {
            self.r[FLAGS] = (self.r[FLAGS] & !(CF | PF | AF | ZF | SF | OF)) | flags;
        } else {
            // C0, C2 and C3 correspond to CF, PF and ZF after FNSTSW AX; SAHF.
            self.fpu.status = (self.fpu.status & !0x4500) | ((flags as u16) << 8);
        }
        for _ in 0..pops {
            self.fpu.pop();
        }
        Ok(())
    }

    pub(super) fn x87(&mut self, mem: &mut Memory, d: &mut Decoder) -> Result<(), Trap> {
        let mr = d.byte(mem)?;
        let bad = Trap::Illegal((d.op as u32) << 8 | mr as u32);
        let kind = mr >> 3 & 7;
        let i = (mr & 7) as usize;
        let depth = self.fpu.depth;
        let st = self.fpu.st;
        if mr < 192 {
            let rm = d.operand(mem, &self.r, mr, 0)?;
            let size = if d.op & 4 == 0 { 4 } else { 8 };
            match (d.op, kind) {
                (0xd9, 5) => self.fpu.control = self.read(mem, &rm, 2)? as u16,
                (0xd9, 7) => self.write(mem, rm, 2, self.fpu.control as u64)?,
                (0xdd, 7) => self.write(mem, rm, 2, self.fpu.status_word() as u64)?,
                (0xdb | 0xdf, 0) | (0xdf, 5) if depth < 8 => {
                    let len = if d.op == 0xdb {
                        4
                    } else if kind == 5 {
                        8
                    } else {
                        2
                    };
                    let v = signed(self.read(mem, &rm, len)?, len);
                    self.fpu.push((v as f64).to_bits());
                }
                (0xdb | 0xdf, 1..=3) | (0xdd, 1) | (0xdf, 7) if depth != 0 => {
                    let len = if d.op == 0xdb {
                        4
                    } else if d.op == 0xdd || kind == 7 {
                        8
                    } else {
                        2
                    };
                    let (bits, flags) = self.fpu.integer(len, kind == 1);
                    if flags & !self.fpu.control != 0 {
                        return Err(bad);
                    }
                    // A fault must leave both the sticky flags and the stack intact.
                    self.write(mem, rm, len, bits)?;
                    self.fpu.status |= flags;
                    if kind != 2 {
                        self.fpu.pop();
                    }
                }

                (0xd9 | 0xdd, 0) if depth < 8 => {
                    let bits = self.read(mem, &rm, size)?;
                    self.fpu.push(vector::scalar(bits, size == 8).to_bits());
                }
                (0xd9 | 0xdd, 2 | 3) if depth != 0 => {
                    let value = if size == 8 {
                        st[0]
                    } else {
                        (f64::from_bits(st[0]) as f32).to_bits() as u64
                    };
                    self.write(mem, rm, size, value)?;
                    if kind == 3 {
                        self.fpu.pop();
                    }
                }
                (0xd8 | 0xdc | 0xda | 0xde, 2 | 3) if depth != 0 => {
                    let rhs = if d.op & 2 == 0 {
                        vector::scalar(self.read(mem, &rm, size)?, size == 8)
                    } else {
                        let len = if d.op == 0xda { 4 } else { 2 };
                        signed(self.read(mem, &rm, len)?, len) as f64
                    };
                    self.x87_compare(rhs.to_bits(), false, false, usize::from(kind == 3), bad)?;
                }
                (0xd8 | 0xdc, 0 | 1 | 4..=7) if depth != 0 => {
                    let value = vector::scalar(self.read(mem, &rm, size)?, size == 8);
                    self.fpu.st[0] = arithmetic(kind, st[0], value.to_bits());
                }
                _ => return Err(bad),
            }
            return Ok(());
        }
        match (d.op, mr) {
            (0xd9, 0xe4) if depth != 0 => self.x87_compare(0, false, false, 0, bad)?,
            (0xda, 0xe9) | (0xde, 0xd9) if depth >= 2 => {
                self.x87_compare(st[1], d.op == 0xda, false, 2, bad)?;
            }
            (0xd8, 0xd0..=0xdf) | (0xdd, 0xe0..=0xef) if i < depth => {
                self.x87_compare(st[i], d.op == 0xdd, false, usize::from(mr & 8 != 0), bad)?;
            }
            (0xdb | 0xdf, 0xe8..=0xf7) if i < depth => {
                self.x87_compare(st[i], mr < 0xf0, true, usize::from(d.op == 0xdf), bad)?;
            }
            (0xda | 0xdb, 0xc0..=0xdf) if i < depth => {
                // B, E, BE, U and their inverses.
                let condition = [2, 4, 6, 10][kind as usize] | (d.op & 1);
                if self.cond(condition) {
                    self.fpu.st[0] = st[i];
                }
            }
            (0xdf, 0xe0) => self.write(mem, Operand::Reg(0), 2, self.fpu.status_word() as u64)?,
            (0xdb, 0xe2) => self.fpu.status &= !0x80ff,
            (0xd9, 0xfc) if depth != 0 => {
                let value = f64::from_bits(st[0]);
                let rounded = self.fpu.round(value);
                if value.is_finite() && value != rounded {
                    if self.fpu.control & 32 == 0 {
                        return Err(bad);
                    }
                    self.fpu.status |= 32;
                }
                self.fpu.st[0] = rounded.to_bits();
            }
            (0xd9, 0xfb | 0xfe | 0xff) if depth != 0 => {
                let value = f64::from_bits(st[0]);
                if !value.is_finite() {
                    return Err(bad);
                }
                if value.abs() >= (1u64 << 63) as f64 {
                    self.fpu.status |= 1 << 10;
                } else {
                    if mr == 0xfb && depth == 8 {
                        return Err(bad);
                    }
                    self.fpu.status &= !(1 << 10);
                    self.fpu.st[0] = if mr == 0xff { value.cos() } else { value.sin() }.to_bits();
                    if mr == 0xfb {
                        self.fpu.push(value.cos().to_bits());
                    }
                }
            }
            (0xdb, 0xe3) => self.fpu = Stack::default(),
            (0xd9, 0xe8 | 0xee) if depth < 8 => {
                self.fpu.push(if mr == 0xe8 { 1f64.to_bits() } else { 0 });
            }
            (0xd9, 0xc0..=0xc7) if depth < 8 && i < depth => self.fpu.push(st[i]),
            (0xd9, 0xc8..=0xcf) if i < depth => self.fpu.st.swap(0, i),
            (0xd9, 0xe0) if depth != 0 => self.fpu.st[0] ^= 1 << 63,
            (0xd9, 0xe1) if depth != 0 => self.fpu.st[0] &= !(1 << 63),
            (0xd9, 0xfa) if depth != 0 => self.fpu.st[0] = f64::from_bits(st[0]).sqrt().to_bits(),
            (0xdd, 0xd0..=0xdf) if i < depth => {
                self.fpu.st[i] = st[0];
                if kind == 3 {
                    self.fpu.pop();
                }
            }
            (0xd8, _) if i < depth && !matches!(kind, 2 | 3) => {
                self.fpu.st[0] = arithmetic(kind, st[0], st[i]);
            }
            (0xdc | 0xde, _) if i < depth && !matches!(kind, 2 | 3) => {
                // DC/DE put the result in ST(i). The reverse forms swap operands.
                self.fpu.st[i] = arithmetic(kind, st[0], st[i]);
                if d.op == 0xde {
                    self.fpu.pop();
                }
            }
            _ => return Err(bad),
        }
        Ok(())
    }
}
