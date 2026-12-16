//! VEX.0F floating-point subset. The low 128 bits alias the legacy XMM registers.
use super::*;

impl X64 {
    pub(super) fn avx(&mut self, mem: &mut Memory, d: &mut Decoder) -> Result<(), Trap> {
        let bad = Trap::Illegal(d.op as u32);
        let first = d.byte(mem)?;
        let control = if d.op == 0xc5 {
            d.rex = (!first >> 5) & 4;
            first
        } else {
            if first & 31 != 1 {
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
        if op == 0x77 && lhs == 0 && pp == 0 {
            self.upper.fill(0);
            if wide {
                self.xmm.fill(0)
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
