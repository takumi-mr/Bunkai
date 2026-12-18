//! RV64 integer execution. Immediate decoding and compressed expansion are shared with RV32.
use super::*;

#[derive(Default)]
pub(crate) struct Rv64 {
    x: [u64; 32],
    pc: u64,
}

fn sx(x: u32) -> u64 {
    x as i32 as u64
}

impl Rv64 {
    fn fetch(&self, mem: &Memory) -> Result<(u32, u64), Trap> {
        if self.pc & 1 != 0 {
            return Err(Trap::Misaligned(self.pc));
        }
        let mut b = [0; 2];
        mem.fetch(self.pc, &mut b)?;
        let low = u16::from_le_bytes(b);
        if low & 3 != 3 {
            return Ok((expand(low, true).ok_or(Trap::Illegal(low as u32))?, 2));
        }
        mem.fetch(self.pc.wrapping_add(2), &mut b)?;
        Ok(((u16::from_le_bytes(b) as u32) << 16 | low as u32, 4))
    }
}

fn alu(raw: u32, a: u64, b: u64) -> Result<u64, Trap> {
    let reg = raw & 32 != 0;
    let word = raw & 8 != 0;
    let f = (raw >> 12) & 7;
    let b = if reg { b } else { sx(imm_i(raw)) };
    let kind = if reg || word {
        raw >> 25
    } else {
        (raw >> 25) & !1
    };
    let sh = b & if word { 31 } else { 63 };
    if reg && kind == 1 {
        if word {
            return match f {
                0 | 4..=7 => Ok(sx(muldiv(f, a as u32, b as u32))),
                _ => Err(Trap::Illegal(raw)),
            };
        }
        let (x, y) = (a as i64, b as i64);
        return Ok(match f {
            0 => a.wrapping_mul(b),
            1 => ((x as i128 * y as i128) >> 64) as u64,
            2 => ((x as i128 * b as i128) >> 64) as u64,
            3 => ((a as u128 * b as u128) >> 64) as u64,
            4 => {
                if b == 0 {
                    u64::MAX
                } else {
                    x.wrapping_div(y) as u64
                }
            }
            5 => a.checked_div(b).unwrap_or(u64::MAX),
            6 => {
                if b == 0 {
                    a
                } else {
                    x.wrapping_rem(y) as u64
                }
            }
            _ => a.checked_rem(b).unwrap_or(a),
        });
    }
    let v = match f {
        0 if !reg || kind == 0 => a.wrapping_add(b),
        0 if kind == 32 => a.wrapping_sub(b),
        1 if kind == 0 => a << sh,
        5 if kind == 0 => {
            if word {
                (a as u32 >> sh) as u64
            } else {
                a >> sh
            }
        }
        5 if kind == 32 => {
            if word {
                (a as i32 >> sh) as u64
            } else {
                (a as i64 >> sh) as u64
            }
        }
        _ if word || (reg && kind != 0) => return Err(Trap::Illegal(raw)),
        2 => ((a as i64) < (b as i64)) as u64,
        3 => (a < b) as u64,
        4 => a ^ b,
        6 => a | b,
        7 => a & b,
        _ => return Err(Trap::Illegal(raw)),
    };
    Ok(if word { sx(v as u32) } else { v })
}

impl Cpu for Rv64 {
    fn bits(&self) -> u32 {
        64
    }
    fn reg_names(&self) -> &'static [&'static str] {
        &NAMES
    }
    fn reg(&self, i: usize) -> u64 {
        self.x.get(i).copied().unwrap_or(0)
    }
    fn set_reg(&mut self, i: usize, v: u64) {
        if (1..32).contains(&i) {
            self.x[i] = v;
        }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
    fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }
    fn reset(&mut self, pc: u64, sp: u64) {
        self.x = [0; 32];
        self.pc = pc;
        self.x[2] = sp;
    }
    fn indirect(&self, mem: &Memory) -> bool {
        // `jalr`, other than the one that is a return
        self.flow(mem) != Flow::Return && self.fetch(mem).is_ok_and(|(raw, _)| raw & 0x7f == 0x67)
    }
    fn flow(&self, mem: &Memory) -> Flow {
        match self.fetch(mem) {
            // `jal` / `jalr` that link to ra (or the alternate link register t0)
            Ok((raw, _))
                if matches!(raw & 0x7f, 0x6f | 0x67) && matches!((raw >> 7) & 31, 1 | 5) =>
            {
                Flow::Call
            }
            // `jalr` that drops the link and jumps to ra (or t0): `ret`
            Ok((raw, _))
                if raw & 0x7f == 0x67
                    && (raw >> 7) & 31 == 0
                    && matches!((raw >> 15) & 31, 1 | 5) =>
            {
                Flow::Return
            }
            _ => Flow::Other,
        }
    }

    fn step(&mut self, mem: &mut Memory) -> Result<(), Trap> {
        let (raw, len) = self.fetch(mem)?;
        let mut next = self.pc.wrapping_add(len);
        let rd = (raw >> 7 & 31) as usize;
        let a = self.x[(raw >> 15 & 31) as usize];
        let b = self.x[(raw >> 20 & 31) as usize];
        let f = raw >> 12 & 7;
        let illegal = Trap::Illegal(raw);
        let value = match raw & 127 {
            0x37 => sx(raw & !4095),
            0x17 => self.pc.wrapping_add(sx(raw & !4095)),
            0x6f | 0x67 => {
                let link = next;
                next = if raw & 8 != 0 {
                    self.pc.wrapping_add(sx(imm_j(raw)))
                } else if f == 0 {
                    a.wrapping_add(sx(imm_i(raw))) & !1
                } else {
                    return Err(illegal);
                };
                link
            }
            0x63 => {
                let taken = match f {
                    0 => a == b,
                    1 => a != b,
                    4 => (a as i64) < (b as i64),
                    5 => (a as i64) >= (b as i64),
                    6 => a < b,
                    7 => a >= b,
                    _ => return Err(illegal),
                };
                self.pc = if taken {
                    self.pc.wrapping_add(sx(imm_b(raw)))
                } else {
                    next
                };
                return Ok(());
            }
            3 if f != 7 => {
                let mut buf = [0; 8];
                let n = 1 << (f & 3);
                mem.read(a.wrapping_add(sx(imm_i(raw))), &mut buf[..n])?;
                let v = u64::from_le_bytes(buf);
                let shift = 64 - 8 * n;
                if f < 4 {
                    ((v << shift) as i64 >> shift) as u64
                } else {
                    v
                }
            }
            0x23 if f < 4 => {
                mem.write(a.wrapping_add(sx(imm_s(raw))), &b.to_le_bytes()[..1 << f])?;
                self.pc = next;
                return Ok(());
            }
            0x2f if matches!(f, 2 | 3) => atomic(mem, raw, a, b, f == 3)?,
            0x13 | 0x33 | 0x1b | 0x3b => alu(raw, a, b)?,
            0x0f if f <= 1 => {
                self.pc = next;
                return Ok(());
            }
            0x73 if raw == 0x73 || raw == 0x100073 => {
                self.pc = next;
                return Err(if raw == 0x73 {
                    Trap::Syscall
                } else {
                    Trap::Break
                });
            }
            _ => return Err(illegal),
        };
        self.set_reg(rd, value);
        self.pc = next;
        Ok(())
    }
    fn syscall(&mut self, mem: &mut Memory, out: &mut Vec<u8>) -> Result<Option<i64>, Fault> {
        let [a, b, c] = [self.x[10], self.x[11], self.x[12]];
        let (ret, exit) = crate::cpu::linux(self.x[17], [a, b, c], mem, out)?;
        self.x[10] = ret;
        Ok(exit)
    }
}
