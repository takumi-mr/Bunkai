//! RISC-V RV32IM: the base integer instructions and multiply / divide.
//!
//! Not emulated yet: the C extension (16-bit instructions), CSRs, atomics,
//! floating point. Such instructions stop the program as illegal.

use crate::cpu::{Cpu, Trap};
use crate::memory::{Fault, Memory};

pub const NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

#[derive(Default)]
pub struct Rv32 {
    x: [u32; 32],
    pc: u32,
}

/// Sign-extended immediates of the instruction formats.
fn imm_i(raw: u32) -> u32 {
    ((raw as i32) >> 20) as u32
}

fn imm_s(raw: u32) -> u32 {
    (((raw as i32) >> 25) << 5) as u32 | ((raw >> 7) & 0x1f)
}

fn imm_b(raw: u32) -> u32 {
    (((raw as i32) >> 31) << 12) as u32
        | ((raw & 0x80) << 4)
        | ((raw >> 20) & 0x7e0)
        | ((raw >> 7) & 0x1e)
}

fn imm_j(raw: u32) -> u32 {
    (((raw as i32) >> 31) << 20) as u32
        | (raw & 0xff000)
        | ((raw >> 9) & 0x800)
        | ((raw >> 20) & 0x7fe)
}

impl Rv32 {
    fn set(&mut self, rd: usize, v: u32) {
        if rd != 0 {
            self.x[rd] = v;
        }
    }

    fn jump(&mut self, target: u32) -> Result<(), Trap> {
        if target & 3 != 0 {
            return Err(Trap::Misaligned(target as u64));
        }
        self.pc = target;
        Ok(())
    }

    fn load(&mut self, mem: &mut Memory, raw: u32) -> Result<(), Trap> {
        let addr = self.x[(raw >> 15) as usize & 31].wrapping_add(imm_i(raw)) as u64;
        let rd = (raw >> 7) as usize & 31;
        let mut b = [0u8; 4];
        let v = match (raw >> 12) & 7 {
            0 => {
                mem.read(addr, &mut b[..1])?;
                b[0] as i8 as i32 as u32
            }
            1 => {
                mem.read(addr, &mut b[..2])?;
                u16::from_le_bytes([b[0], b[1]]) as i16 as i32 as u32
            }
            2 => {
                mem.read(addr, &mut b)?;
                u32::from_le_bytes(b)
            }
            4 => {
                mem.read(addr, &mut b[..1])?;
                b[0] as u32
            }
            5 => {
                mem.read(addr, &mut b[..2])?;
                u16::from_le_bytes([b[0], b[1]]) as u32
            }
            _ => return Err(Trap::Illegal(raw)),
        };
        self.set(rd, v);
        Ok(())
    }

    fn store(&mut self, mem: &mut Memory, raw: u32) -> Result<(), Trap> {
        let addr = self.x[(raw >> 15) as usize & 31].wrapping_add(imm_s(raw)) as u64;
        let v = self.x[(raw >> 20) as usize & 31].to_le_bytes();
        match (raw >> 12) & 7 {
            0 => mem.write(addr, &v[..1])?,
            1 => mem.write(addr, &v[..2])?,
            2 => mem.write(addr, &v)?,
            _ => return Err(Trap::Illegal(raw)),
        }
        Ok(())
    }

    fn branch(&mut self, raw: u32) -> Result<(), Trap> {
        let a = self.x[(raw >> 15) as usize & 31];
        let b = self.x[(raw >> 20) as usize & 31];
        let taken = match (raw >> 12) & 7 {
            0 => a == b,
            1 => a != b,
            4 => (a as i32) < (b as i32),
            5 => (a as i32) >= (b as i32),
            6 => a < b,
            7 => a >= b,
            _ => return Err(Trap::Illegal(raw)),
        };
        if taken {
            self.jump(self.pc.wrapping_add(imm_b(raw)))
        } else {
            self.pc = self.pc.wrapping_add(4);
            Ok(())
        }
    }

    /// OP-IMM (`rhs` is the immediate) and OP (`rhs` is a register).
    fn alu(&mut self, raw: u32, register: bool) -> Result<(), Trap> {
        let a = self.x[(raw >> 15) as usize & 31];
        let b = if register {
            self.x[(raw >> 20) as usize & 31]
        } else {
            imm_i(raw)
        };
        let funct7 = raw >> 25;
        let f3 = (raw >> 12) & 7;
        let sh = b & 31;
        let v = if register {
            match (f3, funct7) {
                (0, 0) => a.wrapping_add(b),
                (0, 0x20) => a.wrapping_sub(b),
                (1, 0) => a << sh,
                (2, 0) => ((a as i32) < (b as i32)) as u32,
                (3, 0) => (a < b) as u32,
                (4, 0) => a ^ b,
                (5, 0) => a >> sh,
                (5, 0x20) => ((a as i32) >> sh) as u32,
                (6, 0) => a | b,
                (7, 0) => a & b,
                (f3, 1) => muldiv(f3, a, b),
                _ => return Err(Trap::Illegal(raw)),
            }
        } else {
            // the upper bits of an immediate only select the shift kind for shifts
            match (f3, funct7) {
                (0, _) => a.wrapping_add(b),
                (1, 0) => a << sh,
                (2, _) => ((a as i32) < (b as i32)) as u32,
                (3, _) => (a < b) as u32,
                (4, _) => a ^ b,
                (5, 0) => a >> sh,
                (5, 0x20) => ((a as i32) >> sh) as u32,
                (6, _) => a | b,
                (7, _) => a & b,
                _ => return Err(Trap::Illegal(raw)),
            }
        };
        self.set((raw >> 7) as usize & 31, v);
        Ok(())
    }
}

fn muldiv(f3: u32, a: u32, b: u32) -> u32 {
    let (sa, sb) = (a as i32, b as i32);
    match f3 {
        0 => a.wrapping_mul(b),
        1 => ((sa as i64 * sb as i64) >> 32) as u32,
        2 => ((sa as i64 * b as i64) >> 32) as u32,
        3 => ((a as u64 * b as u64) >> 32) as u32,
        // division by zero and overflow have defined results, no trap
        4 => match b {
            0 => u32::MAX,
            _ => sa.wrapping_div(sb) as u32,
        },
        5 => a.checked_div(b).unwrap_or(u32::MAX),
        6 => match b {
            0 => a,
            _ => sa.wrapping_rem(sb) as u32,
        },
        _ => a.checked_rem(b).unwrap_or(a),
    }
}

impl Cpu for Rv32 {
    fn bits(&self) -> u32 {
        32
    }

    fn reg_names(&self) -> &'static [&'static str] {
        &NAMES
    }

    fn reg(&self, index: usize) -> u64 {
        self.x.get(index).copied().unwrap_or(0) as u64
    }

    fn set_reg(&mut self, index: usize, value: u64) {
        if index != 0
            && let Some(r) = self.x.get_mut(index)
        {
            *r = value as u32;
        }
    }

    fn pc(&self) -> u64 {
        self.pc as u64
    }

    fn set_pc(&mut self, pc: u64) {
        self.pc = pc as u32;
    }

    fn reset(&mut self, pc: u64, sp: u64) {
        self.x = [0; 32];
        self.x[2] = sp as u32;
        self.pc = pc as u32;
    }

    fn step(&mut self, mem: &mut Memory) -> Result<(), Trap> {
        if self.pc & 3 != 0 {
            return Err(Trap::Misaligned(self.pc as u64));
        }
        let mut word = [0; 4];
        mem.fetch(self.pc as u64, &mut word)?;
        let raw = u32::from_le_bytes(word);
        let rd = (raw >> 7) as usize & 31;
        let next = self.pc.wrapping_add(4);
        match raw & 0x7f {
            0x37 => self.set(rd, raw & 0xffff_f000),
            0x17 => self.set(rd, self.pc.wrapping_add(raw & 0xffff_f000)),
            0x6f => {
                self.set(rd, next);
                return self.jump(self.pc.wrapping_add(imm_j(raw)));
            }
            0x67 if (raw >> 12) & 7 == 0 => {
                let target = self.x[(raw >> 15) as usize & 31].wrapping_add(imm_i(raw)) & !1;
                self.set(rd, next);
                return self.jump(target);
            }
            0x63 => return self.branch(raw),
            0x03 => self.load(mem, raw)?,
            0x23 => self.store(mem, raw)?,
            0x13 => self.alu(raw, false)?,
            0x33 => self.alu(raw, true)?,
            // fence: nothing else can observe the order here
            0x0f => {}
            0x73 => {
                let trap = match raw {
                    0x0000_0073 => Trap::Syscall,
                    0x0010_0073 => Trap::Break,
                    _ => return Err(Trap::Illegal(raw)),
                };
                // the pc is past the instruction, so that continuing does not repeat it
                self.pc = next;
                return Err(trap);
            }
            _ => return Err(Trap::Illegal(raw)),
        }
        self.pc = next;
        Ok(())
    }

    /// Linux numbers: `exit` (93), `write` (64) to stdout / stderr, `read` (63) that finds
    /// end of input. Anything else returns `-ENOSYS`.
    fn syscall(&mut self, mem: &mut Memory, out: &mut Vec<u8>) -> Result<Option<i64>, Fault> {
        let (a0, a1, a2) = (self.x[10], self.x[11], self.x[12]);
        match self.x[17] {
            93 => return Ok(Some(a0 as i32 as i64)),
            64 if a0 == 1 || a0 == 2 => {
                let mut buf = vec![0; a2.min(1 << 16) as usize];
                mem.read(a1 as u64, &mut buf)?;
                // what the program prints is bounded, like everything else it can grow
                if out.len() < 1 << 20 {
                    out.extend_from_slice(&buf);
                }
                self.x[10] = buf.len() as u32;
            }
            63 => self.x[10] = 0,
            _ => self.x[10] = -38i32 as u32,
        }
        Ok(None)
    }
}
