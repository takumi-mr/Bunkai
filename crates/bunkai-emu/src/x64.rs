//! Long-mode integer subset. Decode only bytes needed by the current instruction.
use crate::{Cpu, Fault, Flow, Memory, Trap};

#[derive(Default)]
pub(crate) struct X64 {
    r: [u64; 17],
    pc: u64,
}
const SP: usize = 4;
const FLAGS: usize = 16;
const CF: u64 = 1;
const PF: u64 = 4;
const AF: u64 = 16;
const ZF: u64 = 64;
const SF: u64 = 128;
const OF: u64 = 2048;

struct Decoder {
    next: u64,
    rex: u8,
    op: u8,
}
enum Operand {
    Reg(usize),
    Addr(u64),
}
impl Decoder {
    fn new(pc: u64, mem: &Memory) -> Result<Self, Trap> {
        let mut d = Self {
            next: pc,
            rex: 0,
            op: 0,
        };
        let b = d.byte(mem)?;
        d.op = if (0x40..=0x4f).contains(&b) {
            d.rex = b;
            d.byte(mem)?
        } else {
            b
        };
        Ok(d)
    }
    fn bytes<const N: usize>(&mut self, mem: &Memory) -> Result<[u8; N], Trap> {
        let mut b = [0; N];
        mem.fetch(self.next, &mut b)?;
        self.next = self.next.wrapping_add(N as u64);
        Ok(b)
    }
    fn byte(&mut self, mem: &Memory) -> Result<u8, Trap> {
        Ok(self.bytes::<1>(mem)?[0])
    }
    fn disp(&mut self, mem: &Memory) -> Result<u64, Trap> {
        Ok(i32::from_le_bytes(self.bytes(mem)?) as u64)
    }
    fn base(&self, v: u8) -> usize {
        (v & 7 | (self.rex & 1) << 3) as usize
    }
    // RIP-relative addressing is based on the end of the instruction, including any immediate.
    fn operand(
        &mut self,
        mem: &Memory,
        r: &[u64; 17],
        modrm: u8,
        tail: u64,
    ) -> Result<Operand, Trap> {
        let mode = modrm >> 6;
        let rm = modrm & 7;
        if mode == 3 {
            return Ok(Operand::Reg(self.base(rm)));
        }
        if mode == 0 && rm == 5 {
            let off = self.disp(mem)?;
            return Ok(Operand::Addr(
                self.next.wrapping_add(tail).wrapping_add(off),
            ));
        }
        let base = if rm == 4 {
            let sib = self.byte(mem)?;
            let i = (sib >> 3 & 7 | (self.rex & 2) << 2) as usize;
            let index = if i == 4 { 0 } else { r[i] << (sib >> 6) };
            let b = if mode == 0 && sib & 7 == 5 {
                self.disp(mem)?
            } else {
                r[self.base(sib)]
            };
            b.wrapping_add(index)
        } else {
            r[self.base(rm)]
        };
        let off = match mode {
            1 => self.byte(mem)? as i8 as u64,
            2 => self.disp(mem)?,
            _ => 0,
        };
        Ok(Operand::Addr(base.wrapping_add(off)))
    }
}
impl X64 {
    fn cond(&self, c: u8) -> bool {
        let f = self.r[FLAGS];
        let [o, s, z, p, b] = [OF, SF, ZF, PF, CF].map(|bit| f & bit != 0);
        let yes = match c >> 1 & 7 {
            0 => o,
            1 => b,
            2 => z,
            3 => b || z,
            4 => s,
            5 => p,
            6 => s != o,
            _ => z || s != o,
        };
        yes ^ (c & 1 != 0)
    }
    fn read(&self, mem: &mut Memory, op: &Operand, size: usize) -> Result<u64, Trap> {
        match *op {
            Operand::Reg(i) => Ok(self.r[i]),
            Operand::Addr(a) => {
                let mut b = [0; 8];
                mem.read(a, &mut b[..size])?;
                Ok(u64::from_le_bytes(b))
            }
        }
    }
    fn write(&mut self, mem: &mut Memory, op: Operand, size: usize, v: u64) -> Result<(), Trap> {
        match op {
            Operand::Reg(i) => self.r[i] = if size == 4 { v as u32 as u64 } else { v },
            Operand::Addr(a) => {
                mem.fetch(a, &mut [0; 8][..size])?;
                mem.write(a, &v.to_le_bytes()[..size])?
            }
        }
        Ok(())
    }
    fn push(&mut self, mem: &mut Memory, v: u64) -> Result<(), Trap> {
        let sp = self.r[SP].wrapping_sub(8);
        self.write(mem, Operand::Addr(sp), 8, v)?;
        self.r[SP] = sp;
        Ok(())
    }
    fn alu(&mut self, kind: u8, a: u64, b: u64, size: usize) -> u64 {
        let mask = if size == 8 { u64::MAX } else { u32::MAX as u64 };
        let sign = mask ^ (mask >> 1);
        let (a, b) = (a & mask, b & mask);
        let v = match kind {
            0 => a.wrapping_add(b),
            1 => a | b,
            4 => a & b,
            5 | 7 => a.wrapping_sub(b),
            6 => a ^ b,
            _ => unreachable!(),
        } & mask;
        let mut f = self.r[FLAGS] & !(CF | PF | AF | ZF | SF | OF);
        if v == 0 {
            f |= ZF
        }
        if v & sign != 0 {
            f |= SF
        }
        if (v as u8).count_ones() & 1 == 0 {
            f |= PF
        }
        if matches!(kind, 0 | 5 | 7) {
            let sub = kind != 0;
            if if sub { a < b } else { v < a } {
                f |= CF
            }
            if (a ^ b ^ v) & 16 != 0 {
                f |= AF
            }
            if (a ^ v) & (if sub { a ^ b } else { !(a ^ b) }) & sign != 0 {
                f |= OF
            }
        }
        self.r[FLAGS] = f;
        v
    }
}
impl Cpu for X64 {
    fn bits(&self) -> u32 {
        64
    }
    fn reg_names(&self) -> &'static [&'static str] {
        &[
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15", "rflags",
        ]
    }
    fn reg(&self, i: usize) -> u64 {
        self.r.get(i).copied().unwrap_or(0)
    }
    fn set_reg(&mut self, i: usize, v: u64) {
        if let Some(r) = self.r.get_mut(i) {
            *r = v;
        }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
    fn set_pc(&mut self, pc: u64) {
        self.pc = pc
    }
    fn reset(&mut self, pc: u64, sp: u64) {
        self.pc = pc;
        self.r = [0; 17];
        self.r[SP] = sp;
        self.r[FLAGS] = 2;
    }
    fn flow(&self, mem: &Memory) -> Flow {
        let Ok(mut d) = Decoder::new(self.pc, mem) else {
            return Flow::Other;
        };
        let opcode = d.op;
        match opcode {
            0xe8 => Flow::Call,
            0xff if d.byte(mem).is_ok_and(|m| m & 56 == 16) => Flow::Call,
            0xc3 => Flow::Return,
            _ => Flow::Other,
        }
    }
    fn syscall(&mut self, mem: &mut Memory, out: &mut Vec<u8>) -> Result<Option<i64>, Fault> {
        let n = match self.r[0] {
            0 => 63,
            1 => 64,
            60 => 93,
            231 => 94,
            _ => u64::MAX,
        };
        let (ret, exit) = crate::cpu::linux(n, [self.r[7], self.r[6], self.r[2]], mem, out)?;
        self.r[0] = ret;
        Ok(exit)
    }
    fn step(&mut self, mem: &mut Memory) -> Result<(), Trap> {
        let mut d = Decoder::new(self.pc, mem)?;
        let size = if d.rex & 8 != 0 { 8 } else { 4 };
        let op = d.op;
        let bad = Trap::Illegal(op as u32);
        let reg = d.base(op);
        match op {
            0x90 if d.rex & 1 == 0 => {}
            0xf3 if d.rex == 0 && d.bytes::<3>(mem)? == [15, 30, 250] => {}
            0xcc => {
                self.pc = d.next;
                return Err(Trap::Break);
            }
            0x0f => match d.byte(mem)? {
                5 => {
                    self.pc = d.next;
                    self.r[1] = d.next;
                    self.r[11] = self.r[FLAGS];
                    return Err(Trap::Syscall);
                }
                c @ 0x80..=0x8f => {
                    let off = d.disp(mem)?;
                    if self.cond(c) {
                        d.next = d.next.wrapping_add(off)
                    }
                }
                _ => return Err(bad),
            },
            0x50..=0x57 => self.push(mem, self.r[reg])?,
            0x58..=0x5f | 0xc3 | 0xc9 => {
                let sp = if op == 0xc9 { self.r[5] } else { self.r[SP] };
                let v = self.read(mem, &Operand::Addr(sp), 8)?;
                self.r[SP] = sp.wrapping_add(8);
                match op {
                    0xc3 => d.next = v,
                    0xc9 => self.r[5] = v,
                    _ => self.r[reg] = v,
                }
            }
            0xe8 | 0xe9 | 0xeb | 0x70..=0x7f => {
                let off = if matches!(op, 0xe8 | 0xe9) {
                    d.disp(mem)?
                } else {
                    d.byte(mem)? as i8 as u64
                };
                if op == 0xe8 {
                    self.push(mem, d.next)?;
                }
                if op >= 0xe8 || self.cond(op) {
                    d.next = d.next.wrapping_add(off);
                }
            }
            0xb8..=0xbf => {
                self.r[reg] = if size == 8 {
                    u64::from_le_bytes(d.bytes(mem)?)
                } else {
                    d.disp(mem)? as u32 as u64
                }
            }
            0x89 | 0x8b | 0x8d | 0xc7 | 0xff | 0x81 | 0x83 | 0x85 | 1 | 3 | 9 | 11 | 0x21
            | 0x23 | 0x29 | 0x2b | 0x31 | 0x33 | 0x39 | 0x3b => {
                let mr = d.byte(mem)?;
                let ext = mr >> 3 & 7;
                let i = (ext | (d.rex & 4) << 1) as usize;
                let tail = match op {
                    0xc7 | 0x81 => 4,
                    0x83 => 1,
                    _ => 0,
                };
                let rm = d.operand(mem, &self.r, mr, tail)?;
                match op {
                    0x8d => {
                        let Operand::Addr(a) = rm else {
                            return Err(bad);
                        };
                        self.write(mem, Operand::Reg(i), size, a)?
                    }
                    0x89 => self.write(mem, rm, size, self.r[i])?,
                    0x8b => {
                        let v = self.read(mem, &rm, size)?;
                        self.write(mem, Operand::Reg(i), size, v)?
                    }
                    0xc7 if ext == 0 => {
                        let v = d.disp(mem)?;
                        self.write(mem, rm, size, v)?
                    }
                    0xff if matches!(ext, 2 | 4) => {
                        let target = self.read(mem, &rm, 8)?;
                        if ext == 2 {
                            self.push(mem, d.next)?;
                        }
                        d.next = target;
                    }
                    0xc7 | 0xff => return Err(bad),
                    _ => {
                        let kind = match op {
                            0x81 | 0x83 => ext,
                            0x85 => 4,
                            _ => op >> 3,
                        };
                        if matches!(kind, 2 | 3) {
                            return Err(bad);
                        }
                        let (dst, b) = match op {
                            0x81 => (rm, d.disp(mem)?),
                            0x83 => (rm, d.byte(mem)? as i8 as u64),
                            _ if op & 2 != 0 => (Operand::Reg(i), self.read(mem, &rm, size)?),
                            _ => (rm, self.r[i]),
                        };
                        let a = self.read(mem, &dst, size)?;
                        let v = self.alu(kind, a, b, size);
                        if kind != 7 && op != 0x85 {
                            self.write(mem, dst, size, v)?;
                        }
                    }
                }
            }
            _ => return Err(bad),
        }
        self.pc = d.next;
        Ok(())
    }
}
