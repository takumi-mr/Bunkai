//! RISC-V RV32IMAC: the base integer instructions, multiply / divide, atomics and the compressed
//! (16-bit) instructions.
//!
//! Not emulated yet: CSRs, floating point (including the compressed loads and
//! stores of floating-point registers). Such instructions stop the program as illegal.

pub(crate) mod rv64;
use crate::cpu::{Cpu, Flow, Trap};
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

// aq/rl need no extra ordering: the single hart executes in program order.
fn atomic(mem: &mut Memory, raw: u32, addr: u64, rhs: u64, double: bool) -> Result<u64, Trap> {
    let op = raw >> 27;
    if !matches!(op, 0..=4 | 8 | 12 | 16 | 20 | 24 | 28) || (op == 2 && (raw >> 20) & 31 != 0) {
        return Err(Trap::Illegal(raw));
    }
    let size = if double { 8 } else { 4 };
    let rhs = if double {
        rhs
    } else {
        rhs as u32 as i32 as u64
    };
    if addr & (size - 1) != 0 {
        return Err(Trap::Misaligned(addr));
    }
    let reservation = Some((addr, size as u8));
    if op == 3 {
        if !mem.is_mapped(addr) {
            return Err(Fault::Unmapped(addr).into());
        }
        if mem.reservation.take() != reservation {
            return Ok(1);
        }
        mem.write(addr, &rhs.to_le_bytes()[..size as usize])?;
        return Ok(0);
    }
    let old = if double {
        let mut buf = [0; 8];
        mem.read(addr, &mut buf)?;
        u64::from_le_bytes(buf)
    } else {
        mem.read_u32(addr)? as i32 as u64
    };
    let new = match op {
        0 => old.wrapping_add(rhs),
        1 => rhs,
        2 => {
            mem.reservation = reservation;
            return Ok(old);
        }
        4 => old ^ rhs,
        8 => old | rhs,
        12 => old & rhs,
        16 => (old as i64).min(rhs as i64) as u64,
        20 => (old as i64).max(rhs as i64) as u64,
        24 => old.min(rhs),
        28 => old.max(rhs),
        _ => unreachable!(),
    };
    mem.write(addr, &new.to_le_bytes()[..size as usize])?;
    Ok(old)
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
    /// The instruction at the pc as a 32-bit word (a compressed one is expanded) and its
    /// length in bytes.
    fn fetch(&self, mem: &Memory) -> Result<(u32, u32), Trap> {
        if self.pc & 1 != 0 {
            return Err(Trap::Misaligned(self.pc as u64));
        }
        let mut half = [0; 2];
        mem.fetch(self.pc as u64, &mut half)?;
        let low = u16::from_le_bytes(half);
        if low & 3 == 3 {
            // the second half is fetched on its own: the instruction may end a mapping
            mem.fetch(self.pc as u64 + 2, &mut half)?;
            Ok(((u16::from_le_bytes(half) as u32) << 16 | low as u32, 4))
        } else {
            // a compressed instruction is the same operation as a 32-bit one
            let raw = expand(low, false).ok_or(Trap::Illegal(low as u32))?;
            Ok((raw, 2))
        }
    }

    fn set(&mut self, rd: usize, v: u32) {
        if rd != 0 {
            self.x[rd] = v;
        }
    }

    fn jump(&mut self, target: u32) -> Result<(), Trap> {
        // 16-bit instructions are allowed, so only odd addresses cannot be fetched from
        if target & 1 != 0 {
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

    /// `next` is the address after this instruction.
    fn branch(&mut self, raw: u32, next: u32) -> Result<(), Trap> {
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
            self.pc = next;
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

// --- the C extension: each instruction expands to the 32-bit one that does the same ---

fn enc_i(op: u32, f3: u32, rd: u32, rs1: u32, imm: u32) -> u32 {
    (imm & 0xfff) << 20 | rs1 << 15 | f3 << 12 | rd << 7 | op
}

fn enc_s(f3: u32, rs1: u32, rs2: u32, imm: u32) -> u32 {
    (imm >> 5 & 0x7f) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | (imm & 0x1f) << 7 | 0x23
}

fn enc_r(f7: u32, f3: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
    f7 << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | rd << 7 | 0x33
}

fn enc_b(f3: u32, rs1: u32, rs2: u32, imm: u32) -> u32 {
    (imm >> 12 & 1) << 31
        | (imm >> 5 & 0x3f) << 25
        | rs2 << 20
        | rs1 << 15
        | f3 << 12
        | (imm >> 1 & 0xf) << 8
        | (imm >> 11 & 1) << 7
        | 0x63
}

fn enc_j(rd: u32, imm: u32) -> u32 {
    (imm >> 20 & 1) << 31
        | (imm >> 1 & 0x3ff) << 21
        | (imm >> 11 & 1) << 20
        | (imm >> 12 & 0xff) << 12
        | rd << 7
        | 0x6f
}

/// `bits` of `h` from `lo`, then shifted to `to`.
fn bits(h: u32, hi: u32, lo: u32, to: u32) -> u32 {
    (h >> lo & ((1 << (hi - lo + 1)) - 1)) << to
}

/// sign-extends the low `width` bits
fn sext(v: u32, width: u32) -> u32 {
    (((v << (32 - width)) as i32) >> (32 - width)) as u32
}

/// The 32-bit instruction that a 16-bit one stands for, or `None` when it is reserved or
/// needs floating point.
fn expand(half: u16, rv64: bool) -> Option<u32> {
    let h = half as u32;
    let f3 = h >> 13;
    // the registers x8..x15 that the short forms can name
    let rd_ = 8 + bits(h, 4, 2, 0);
    let rs1_ = 8 + bits(h, 9, 7, 0);
    let rd = bits(h, 11, 7, 0);
    let rs2 = bits(h, 6, 2, 0);
    // the 6-bit immediate of c.addi, c.li, c.andi, c.lui
    let imm6 = sext(bits(h, 12, 12, 5) | bits(h, 6, 2, 0), 6);
    // word offset of c.lw / c.sw
    let off_w = bits(h, 12, 10, 3) | bits(h, 6, 6, 2) | bits(h, 5, 5, 6);
    let off_d = bits(h, 12, 10, 3) | bits(h, 6, 5, 6);
    match (h & 3, f3) {
        (0, 3) if rv64 => Some(enc_i(3, 3, rd_, rs1_, off_d)),
        (0, 7) if rv64 => Some(enc_s(3, rs1_, rd_, off_d)),
        (1, 1) if rv64 => (rd != 0).then(|| enc_i(0x1b, 0, rd, rd, imm6)),
        (2, 3) if rv64 => (rd != 0).then(|| {
            enc_i(
                3,
                3,
                rd,
                2,
                bits(h, 12, 12, 5) | bits(h, 6, 5, 3) | bits(h, 4, 2, 6),
            )
        }),
        (2, 7) if rv64 => Some(enc_s(3, 2, rs2, bits(h, 12, 10, 3) | bits(h, 9, 7, 6))),
        (0, 0) => {
            let imm = bits(h, 12, 11, 4) | bits(h, 10, 7, 6) | bits(h, 6, 6, 2) | bits(h, 5, 5, 3);
            (imm != 0).then(|| enc_i(0x13, 0, rd_, 2, imm))
        }
        (0, 2) => Some(enc_i(0x03, 2, rd_, rs1_, off_w)),
        (0, 6) => Some(enc_s(2, rs1_, rd_, off_w)),
        (1, 0) => Some(enc_i(0x13, 0, rd, rd, imm6)),
        (1, 1 | 5) => {
            let imm = sext(
                bits(h, 12, 12, 11)
                    | bits(h, 11, 11, 4)
                    | bits(h, 10, 9, 8)
                    | bits(h, 8, 8, 10)
                    | bits(h, 7, 7, 6)
                    | bits(h, 6, 6, 7)
                    | bits(h, 5, 3, 1)
                    | bits(h, 2, 2, 5),
                12,
            );
            Some(enc_j(if f3 == 1 { 1 } else { 0 }, imm))
        }
        (1, 2) => Some(enc_i(0x13, 0, rd, 0, imm6)),
        (1, 3) if rd == 2 => {
            let imm = sext(
                bits(h, 12, 12, 9)
                    | bits(h, 6, 6, 4)
                    | bits(h, 5, 5, 6)
                    | bits(h, 4, 3, 7)
                    | bits(h, 2, 2, 5),
                10,
            );
            (imm != 0).then(|| enc_i(0x13, 0, 2, 2, imm))
        }
        (1, 3) => (imm6 != 0 && rd != 0).then_some((imm6 & 0xfffff) << 12 | rd << 7 | 0x37),
        (1, 4) => {
            let r = rs1_;
            let shamt = imm6 & 63;
            // on RV32 a shift amount of 32 or more is reserved
            let wide = h >> 12 & 1 != 0;
            match h >> 10 & 3 {
                0 if rv64 || !wide => Some(enc_i(0x13, 5, r, r, shamt)),
                1 if rv64 || !wide => Some(enc_i(0x13, 5, r, r, 0x400 | shamt)),
                2 => Some(enc_i(0x13, 7, r, r, imm6)),
                3 if rv64 && wide && h & 64 == 0 => {
                    Some(enc_r(if h & 32 == 0 { 32 } else { 0 }, 0, r, r, rd_) | 8)
                }
                3 if !wide => {
                    let r2 = 8 + bits(h, 4, 2, 0);
                    let (f7, f3) = [(0x20, 0), (0, 4), (0, 6), (0, 7)][(h >> 5 & 3) as usize];
                    Some(enc_r(f7, f3, r, r, r2))
                }
                _ => None,
            }
        }
        (1, 6 | 7) => {
            let imm = sext(
                bits(h, 12, 12, 8)
                    | bits(h, 11, 10, 3)
                    | bits(h, 6, 5, 6)
                    | bits(h, 4, 3, 1)
                    | bits(h, 2, 2, 5),
                9,
            );
            Some(enc_b(if f3 == 6 { 0 } else { 1 }, rs1_, 0, imm))
        }
        (2, 0) if rv64 || h >> 12 & 1 == 0 => Some(enc_i(0x13, 1, rd, rd, imm6 & 63)),
        (2, 2) => {
            let imm = bits(h, 12, 12, 5) | bits(h, 6, 4, 2) | bits(h, 3, 2, 6);
            (rd != 0).then(|| enc_i(0x03, 2, rd, 2, imm))
        }
        (2, 4) => match (h >> 12 & 1, rs2) {
            (0, 0) => (rd != 0).then(|| enc_i(0x67, 0, 0, rd, 0)),
            (0, _) => Some(enc_r(0, 0, rd, 0, rs2)),
            (_, 0) if rd == 0 => Some(0x0010_0073),
            (_, 0) => Some(enc_i(0x67, 0, 1, rd, 0)),
            _ => Some(enc_r(0, 0, rd, rd, rs2)),
        },
        (2, 6) => {
            let imm = bits(h, 12, 9, 2) | bits(h, 8, 7, 6);
            Some(enc_s(2, 2, rs2, imm))
        }
        _ => None,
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

    fn regs(&self, out: &mut [u64]) -> usize {
        let n = self.x.len().min(out.len());
        for (o, r) in out.iter_mut().zip(&self.x) {
            *o = *r as u64;
        }
        n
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
        let rd = (raw >> 7) as usize & 31;
        let next = self.pc.wrapping_add(len);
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
            0x63 => return self.branch(raw, next),
            0x03 => self.load(mem, raw)?,
            0x2f if (raw >> 12) & 7 == 2 => {
                let addr = self.x[(raw >> 15) as usize & 31] as u64;
                let rhs = self.x[(raw >> 20) as usize & 31];
                self.set(rd, atomic(mem, raw, addr, rhs as u64, false)? as u32);
            }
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
