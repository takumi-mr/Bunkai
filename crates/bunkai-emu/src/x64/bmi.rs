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
}
