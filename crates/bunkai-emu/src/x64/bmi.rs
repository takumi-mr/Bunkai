//! VEX-encoded operations on integer registers.
use super::*;

impl X64 {
    fn bit_flags(&mut self, result: u64, size: usize, carry: bool) {
        // OF is cleared. Leave the undefined AF and PF unchanged.
        self.r[FLAGS] &= !(SF | ZF | OF | CF);
        if result == 0 {
            self.r[FLAGS] |= ZF;
        }
        if result & (1 << (size * 8 - 1)) != 0 {
            self.r[FLAGS] |= SF;
        }
        if carry {
            self.r[FLAGS] |= CF;
        }
    }

    pub(super) fn bmi1(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        op: u8,
        control: u8,
    ) -> Result<(), Trap> {
        let size = if control & 128 != 0 { 8 } else { 4 };
        let v = (!control >> 3 & 15) as usize;
        let mr = d.byte(mem)?;
        let group = mr >> 3 & 7;
        // BLS* use ModRM.reg as an opcode extension and VEX.vvvv as the destination.
        let dst = if op == 0xf3 {
            if !matches!(group, 1..=3) {
                return Err(Trap::Illegal(op.into()));
            }
            v
        } else {
            (group | (d.rex & 4) << 1) as usize
        };
        let rm = d.operand(mem, &self.r, mr, 0)?;
        let x = self.read(mem, &rm, size)?;
        let (result, carry) = match op {
            0xf2 => (!self.r[v] & x, false),
            0xf3 => match group {
                1 => (x & x.wrapping_sub(1), x == 0),
                2 => ((x ^ x.wrapping_sub(1)) & mask(size), x == 0),
                _ => (x.isolate_lowest_one(), x != 0),
            },
            _ => {
                let start = (self.r[v] & 255) as u32;
                let len = (self.r[v] >> 8 & 255) as u32;
                let field = x.checked_shr(start).unwrap_or(0);
                (
                    field & 1u64.checked_shl(len).unwrap_or(0).wrapping_sub(1),
                    false,
                )
            }
        };
        self.bit_flags(result, size, carry);
        self.write(mem, Operand::Reg(dst), size, result)
    }

    pub(super) fn bmi2(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        op: u8,
        control: u8,
    ) -> Result<(), Trap> {
        let size = if control & 128 != 0 { 8 } else { 4 };
        let width = (size * 8) as u32;
        let v = (!control >> 3 & 15) as usize;
        let mr = d.byte(mem)?;
        let dst = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, u64::from(op == 0xf0))?;
        let pp = control & 3;
        let shift = if op == 0xf0 {
            u32::from(d.byte(mem)?)
        } else {
            self.r[v] as u32
        } & (width - 1);
        let x = self.read(mem, &rm, size)?;
        let result = match (op, pp) {
            (0xf0, _) if size == 4 => (x as u32).rotate_right(shift) as u64,
            (0xf0, _) => x.rotate_right(shift),
            (0xf5, 0) => {
                let index = self.r[v] as u8 as u32;
                let value = if index >= width {
                    x
                } else {
                    x & ((1 << index) - 1)
                };
                self.bit_flags(value, size, index >= width);
                value
            }
            (0xf5, _) => {
                // PEXT packs selected bits; PDEP scatters consecutive bits.
                let mut out = 0;
                let mut selected = x;
                let mut packed = 1u64;
                while selected != 0 {
                    let bit = selected.isolate_lowest_one();
                    let (from, to) = if pp == 2 {
                        (bit, packed)
                    } else {
                        (packed, bit)
                    };
                    if self.r[v] & from != 0 {
                        out |= to;
                    }
                    selected &= selected - 1;
                    packed <<= 1;
                }
                out
            }
            (0xf6, _) => {
                // Read both sources before either write. For coincident
                // destinations the high half is the final value.
                let product = u128::from(self.r[2] & mask(size)) * u128::from(x);
                self.write(mem, Operand::Reg(v), size, product as u64)?;
                (product >> width) as u64
            }
            (0xf7, 1) => x << shift,
            (0xf7, 2) => (signed(x, size) >> shift) as u64,
            (0xf7, 3) => x >> shift,
            _ => unreachable!(),
        };
        self.write(mem, Operand::Reg(dst), size, result)
    }
}
