//! Contiguous logical x87 stack with binary64 precision (ADR-0055).
use super::*;

#[derive(Default)]
pub(super) struct Stack {
    pub(super) st: [u64; 8],
    pub(super) depth: usize,
}

impl Stack {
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
                        self.fpu.pop()
                    }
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
            (0xdb, 0xe3) => self.fpu = Stack::default(),
            (0xd9, 0xe8 | 0xee) if depth < 8 => {
                self.fpu.push(if mr == 0xe8 { 1f64.to_bits() } else { 0 })
            }
            (0xd9, 0xc0..=0xc7) if depth < 8 && i < depth => self.fpu.push(st[i]),
            (0xd9, 0xc8..=0xcf) if i < depth => self.fpu.st.swap(0, i),
            (0xd9, 0xe0) if depth != 0 => self.fpu.st[0] ^= 1 << 63,
            (0xd9, 0xe1) if depth != 0 => self.fpu.st[0] &= !(1 << 63),
            (0xd9, 0xfa) if depth != 0 => self.fpu.st[0] = f64::from_bits(st[0]).sqrt().to_bits(),
            (0xdd, 0xd0..=0xdf) if i < depth => {
                self.fpu.st[i] = st[0];
                if kind == 3 {
                    self.fpu.pop()
                }
            }
            (0xd8, _) if i < depth && !matches!(kind, 2 | 3) => {
                self.fpu.st[0] = arithmetic(kind, st[0], st[i])
            }
            (0xdc | 0xde, _) if i < depth && !matches!(kind, 2 | 3) => {
                // DC/DE put the result in ST(i). The reverse forms swap operands.
                self.fpu.st[i] = arithmetic(kind, st[0], st[i]);
                if d.op == 0xde {
                    self.fpu.pop()
                }
            }
            _ => return Err(bad),
        }
        Ok(())
    }
}
