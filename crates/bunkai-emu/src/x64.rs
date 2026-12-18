//! Long-mode integer and SSE subset. Decode only bytes needed by the current instruction.
mod avx;
mod bmi;
mod general;
mod packed;
mod simd;
mod x87;
use crate::vector::{self, Op};
use crate::{Cpu, Fault, Flow, Memory, Trap};

#[derive(Default)]
pub(crate) struct X64 {
    r: [u64; 17],
    xmm: [u128; 16],
    mxcsr: u64,
    fpu: x87::Stack,
    upper: [u128; 16],
    /// bases of the FS and GS segments (thread-local storage)
    fs: u64,
    gs: u64,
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
    prefix: u8,
    rex: u8,
    op: u8,
    /// 66 before the opcode: 16-bit operands, also when F2 / F3 is the mandatory prefix
    word: bool,
    addr32: bool,
    /// the segment override (0x64 or 0x65) and, once known, its base
    segment_prefix: u8,
    segment: u64,
}
fn mask(size: usize) -> u64 {
    u64::MAX >> (64 - size * 8)
}

fn signed(v: u64, size: usize) -> i64 {
    let shift = 64 - size * 8;
    (v << shift) as i64 >> shift
}

enum Operand {
    High(usize),
    Reg(usize),
    Addr(u64),
}
impl Decoder {
    fn new(pc: u64, mem: &Memory) -> Result<Self, Trap> {
        let mut d = Self {
            next: pc,
            prefix: 0,
            rex: 0,
            op: 0,
            word: false,
            addr32: false,
            segment_prefix: 0,
            segment: 0,
        };
        let mut b = d.byte(mem)?;
        // An instruction is at most 15 bytes long. LOCK changes nothing on one hart,
        // and the other segment overrides have a base of zero in long mode.
        for _ in 0..14 {
            match b {
                0x66 => d.word = true,
                0x67 => d.addr32 = true,
                0xf2 | 0xf3 => d.prefix = b,
                0x64 | 0x65 => d.segment_prefix = b,
                0x26 | 0x2e | 0x36 | 0x3e | 0xf0 => {}
                _ => break,
            }
            b = d.byte(mem)?;
        }
        if d.prefix == 0 && d.word {
            d.prefix = 0x66;
        }
        d.op = if (0x40..=0x4f).contains(&b) {
            d.rex = b;
            d.byte(mem)?
        } else {
            b
        };
        // Only these implicit-address instructions implement the override.
        if d.addr32 && !matches!(d.op, 0xd7 | 0xe0..=0xe3) {
            return Err(Trap::Illegal(0x67));
        }
        Ok(d)
    }
    fn bytes<const N: usize>(&mut self, mem: &Memory) -> Result<[u8; N], Trap> {
        let mut b = [0; N];
        mem.fetch(self.next, &mut b)?;
        self.next = self.next.wrapping_add(N as u64);
        Ok(b)
    }
    fn peek(&self, mem: &Memory) -> Result<u8, Trap> {
        let mut b = [0];
        mem.fetch(self.next, &mut b)?;
        Ok(b[0])
    }
    fn byte(&mut self, mem: &Memory) -> Result<u8, Trap> {
        Ok(self.bytes::<1>(mem)?[0])
    }
    fn disp(&mut self, mem: &Memory) -> Result<u64, Trap> {
        Ok(i32::from_le_bytes(self.bytes(mem)?) as u64)
    }
    fn register(&self, i: usize, size: usize) -> Operand {
        if self.rex == 0 && size == 1 && (4..8).contains(&i) {
            Operand::High(i - 4)
        } else {
            Operand::Reg(i)
        }
    }
    fn sized_operand(
        &mut self,
        mem: &Memory,
        r: &[u64; 17],
        mr: u8,
        tail: u64,
        size: usize,
    ) -> Result<Operand, Trap> {
        if mr >= 192 {
            Ok(self.register(self.base(mr), size))
        } else {
            self.operand(mem, r, mr, tail)
        }
    }
    fn immediate(&mut self, mem: &Memory, size: usize) -> Result<u64, Trap> {
        match size {
            1 => Ok(self.byte(mem)? as u64),
            2 => Ok(u16::from_le_bytes(self.bytes(mem)?) as u64),
            _ => self.disp(mem),
        }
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
                self.next
                    .wrapping_add(tail)
                    .wrapping_add(off)
                    .wrapping_add(self.segment),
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
        Ok(Operand::Addr(
            base.wrapping_add(off).wrapping_add(self.segment),
        ))
    }
}
fn binary(op: u8, a: u128, b: u128, bits: usize, width: usize) -> u128 {
    let mask = vector::low(width);
    match op {
        0x54 => a & b,
        0x55 => !a & b,
        0x56 => a | b,
        0x57 => a ^ b,
        _ => {
            let operation = match op {
                0x58 => Op::Add,
                0x59 => Op::Mul,
                0x5c => Op::Sub,
                0x5e => Op::Div,
                _ => unreachable!(),
            };
            a & !mask | vector::float(a, b, bits, width, operation)
        }
    }
}
impl X64 {
    fn scalar_fp(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        op: u8,
        merge: Option<usize>,
    ) -> Result<(), Trap> {
        let double = matches!(d.prefix, 0x66 | 0xf2);
        let int_size = if d.rex & 8 != 0 { 8 } else { 4 };
        let mr = d.byte(mem)?;
        let dst = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, 0)?;
        let raw = if op == 0x2a {
            self.read(mem, &rm, int_size)?
        } else {
            match rm {
                Operand::Reg(i) => self.xmm[i] as u64,
                _ => self.read(mem, &rm, if double { 8 } else { 4 })?,
            }
        };
        let value = vector::scalar(raw, double);
        match op {
            0x2e | 0x2f => {
                let lhs = self.xmm[dst] as u64;
                let order = vector::scalar(lhs, double).partial_cmp(&value);
                if order.is_none()
                    && (op == 0x2f
                        || vector::signaling_nan(lhs, double)
                        || vector::signaling_nan(raw, double))
                {
                    self.mxcsr |= 1;
                }
                use std::cmp::Ordering::*;
                self.r[FLAGS] &= !(CF | PF | AF | ZF | SF | OF);
                self.r[FLAGS] |= match order {
                    Some(Less) => CF,
                    Some(Equal) => ZF,
                    Some(Greater) => 0,
                    None => CF | PF | ZF,
                };
            }
            0x2c | 0x2d => {
                let result = self.fp_integer(value, int_size, op == 0x2c);
                self.write(mem, Operand::Reg(dst), int_size, result)?;
            }
            _ => {
                let int = signed(raw, int_size);
                let to_double = if op == 0x2a { double } else { !double };
                let result = if to_double {
                    (if op == 0x2a { int as f64 } else { value }).to_bits() as u128
                } else {
                    (if op == 0x2a { int as f32 } else { value as f32 }).to_bits() as u128
                };
                self.xmm[dst] = self.xmm[merge.unwrap_or(dst)]
                    & !vector::low(if to_double { 64 } else { 32 })
                    | result;
                if merge.is_some() {
                    self.upper[dst] = 0;
                }
            }
        }
        Ok(())
    }

    // Legacy SSE scalar register operations preserve the rest of the destination.
    // A scalar MOV from memory instead clears all upper bits.
    fn sse(&mut self, mem: &mut Memory, d: &mut Decoder, op: u8) -> Result<(), Trap> {
        let bad = Trap::Illegal(0x0f00 | op as u32);
        let scalar = matches!(d.prefix, 0xf2 | 0xf3);
        let bits = if matches!(d.prefix, 0x66 | 0xf2) {
            64
        } else {
            32
        };
        let width = if scalar { bits } else { 128 };
        let bytes = width / 8;
        let mask = vector::low(width);
        if scalar && !matches!(op, 0x10 | 0x11 | 0x58 | 0x59 | 0x5c | 0x5e) {
            return Err(bad);
        }
        let mr = d.byte(mem)?;
        let dst = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, 0)?;
        let a = self.xmm[dst];
        if matches!(op, 0x28 | 0x29)
            && let Operand::Addr(addr) = rm
            && addr & 15 != 0
        {
            return Err(Trap::Misaligned(addr));
        }
        if matches!(op, 0x11 | 0x29) {
            match rm {
                Operand::Reg(i) => self.xmm[i] = self.xmm[i] & !mask | a & mask,
                Operand::Addr(addr) => {
                    mem.fetch(addr, &mut [0; 16][..bytes])?;
                    mem.write(addr, &a.to_le_bytes()[..bytes])?;
                }
                _ => unreachable!(),
            }
            return Ok(());
        }
        let b = match rm {
            Operand::Reg(i) => self.xmm[i],
            Operand::Addr(addr) => {
                let mut buf = [0; 16];
                mem.read(addr, &mut buf[..bytes])?;
                u128::from_le_bytes(buf)
            }
            _ => unreachable!(),
        };
        self.xmm[dst] = match op {
            0x10 | 0x28 => {
                if matches!(rm, Operand::Addr(_)) {
                    b
                } else {
                    a & !mask | b & mask
                }
            }
            _ => binary(op, a, b, bits, width),
        };
        Ok(())
    }
    fn double_shift(&mut self, a: u64, b: u64, size: usize, count: u8, right: bool) -> u64 {
        if count == 0 {
            return a;
        }
        let bits = 8 * size;
        let b = b & mask(size);
        // Shift the concatenated pair. This also gives a deterministic result
        // for the architecturally undefined 16-bit counts above 16.
        let pair = if right {
            (b as u128) << bits | a as u128
        } else {
            (a as u128) << bits | b as u128
        };
        let (result, carry) = if right {
            ((pair >> count) as u64, (pair >> (count - 1)) & 1)
        } else {
            (
                ((pair << count) >> bits) as u64,
                (pair >> (2 * bits - count as usize)) & 1,
            )
        };
        let v = self.alu(4, result, result, size);
        self.r[FLAGS] |= carry as u64;
        if count == 1 && (v ^ a) >> (bits - 1) != 0 {
            self.r[FLAGS] |= OF;
        }
        v
    }
    fn shift(&mut self, kind: u8, mut v: u64, size: usize, count: u8) -> u64 {
        let count = count & if size == 8 { 63 } else { 31 };
        let mask = mask(size);
        let top = mask ^ (mask >> 1);
        let mut carry = self.r[FLAGS] & CF;
        let original = v;
        // At most 63 iterations, including through-carry rotates.
        for _ in 0..count {
            let high = u64::from(v & top != 0);
            let low = v & 1;
            (v, carry) = match kind {
                0 => ((v << 1 & mask) | high, high),
                1 => ((v >> 1) | (low * top), low),
                2 => ((v << 1 & mask) | carry, high),
                3 => ((v >> 1) | (carry * top), low),
                4 | 6 => (v << 1 & mask, high),
                5 => (v >> 1, low),
                _ => (v >> 1 | v & top, low),
            }
        }
        if count != 0 {
            if kind >= 4 {
                self.alu(4, v, v, size);
            }
            self.r[FLAGS] = self.r[FLAGS] & !CF | carry;
            if count == 1 {
                let overflow = match kind {
                    1 | 3 => (v ^ (v << 1)) & top != 0,
                    5 => original & top != 0,
                    7 => false,
                    _ => (v & top != 0) != (carry != 0),
                };
                self.r[FLAGS] = self.r[FLAGS] & !OF | (u64::from(overflow) * OF);
            }
        }
        v
    }
    fn product(&mut self, a: u64, b: u64, size: usize, is_signed: bool) -> u128 {
        let (value, overflow) = if is_signed {
            let v = signed(a, size) as i128 * signed(b, size) as i128;
            (v as u128, v != signed(v as u64, size) as i128)
        } else {
            let v = (a & mask(size)) as u128 * (b & mask(size)) as u128;
            (v, v > mask(size) as u128)
        };
        self.r[FLAGS] = self.r[FLAGS] & !(CF | OF) | if overflow { CF | OF } else { 0 };
        value
    }
    // The byte form uses AH:AL. Wider forms use the low halves of RDX:RAX.
    fn implicit_pair(
        &mut self,
        mem: &mut Memory,
        kind: u8,
        size: usize,
        b: u64,
    ) -> Result<(), Trap> {
        let bits = size * 8;
        let (lo, hi) = if kind < 6 {
            let v = self.product(self.r[0], b, size, kind == 5);
            (v as u64, (v >> bits) as u64)
        } else {
            let high = if size == 1 { self.r[0] >> 8 } else { self.r[2] };
            let a = ((high & mask(size)) as u128) << bits | (self.r[0] & mask(size)) as u128;
            if b == 0 {
                return Err(Trap::Divide);
            }
            if kind == 6 {
                let q = a / b as u128;
                if q > mask(size) as u128 {
                    return Err(Trap::Divide);
                }
                (q as u64, (a % b as u128) as u64)
            } else {
                let sh = 128 - 2 * bits;
                let a = (a << sh) as i128 >> sh;
                let b = signed(b, size) as i128;
                let q = a.checked_div(b).ok_or(Trap::Divide)?;
                if signed(q as u64, size) as i128 != q {
                    return Err(Trap::Divide);
                }
                (q as u64, (a % b) as u64)
            }
        };
        self.write(mem, Operand::Reg(0), size, lo)?;
        self.write(
            mem,
            if size == 1 {
                Operand::High(0)
            } else {
                Operand::Reg(2)
            },
            size,
            hi,
        )
    }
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
            Operand::High(i) => Ok(self.r[i] >> 8 & 255),
            Operand::Reg(i) => Ok(self.r[i] & mask(size)),
            Operand::Addr(a) => {
                let mut b = [0; 8];
                mem.read(a, &mut b[..size])?;
                Ok(u64::from_le_bytes(b))
            }
        }
    }
    fn write(&mut self, mem: &mut Memory, op: Operand, size: usize, v: u64) -> Result<(), Trap> {
        match op {
            Operand::High(i) => self.r[i] = self.r[i] & !0xff00 | (v & 255) << 8,
            Operand::Reg(i) => {
                self.r[i] = if size < 4 {
                    self.r[i] & !mask(size) | v & mask(size)
                } else {
                    v & mask(size)
                }
            }
            Operand::Addr(a) => {
                mem.fetch(a, &mut [0; 8][..size])?;
                mem.write(a, &v.to_le_bytes()[..size])?;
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
        let mask = mask(size);
        let sign = mask ^ (mask >> 1);
        let (a, b) = (a & mask, b & mask);
        let carry = if matches!(kind, 2 | 3) {
            self.r[FLAGS] & CF
        } else {
            0
        };
        let v = match kind {
            0 | 2 => a.wrapping_add(b).wrapping_add(carry),
            1 => a | b,
            4 => a & b,
            3 | 5 | 7 => a.wrapping_sub(b).wrapping_sub(carry),
            6 => a ^ b,
            _ => unreachable!(),
        } & mask;
        let mut f = self.r[FLAGS] & !(CF | PF | AF | ZF | SF | OF);
        if v == 0 {
            f |= ZF;
        }
        if v & sign != 0 {
            f |= SF;
        }
        if (v as u8).count_ones() & 1 == 0 {
            f |= PF;
        }
        if matches!(kind, 0 | 2 | 3 | 5 | 7) {
            let sub = matches!(kind, 3 | 5 | 7);
            let out = if sub {
                a < b || (a == b && carry == 1)
            } else {
                v < a || (v == a && carry == 1)
            };
            if out {
                f |= CF;
            }
            if (a ^ b ^ v) & 16 != 0 {
                f |= AF;
            }
            if (a ^ v) & (if sub { a ^ b } else { !(a ^ b) }) & sign != 0 {
                f |= OF;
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
            "rax",
            "rcx",
            "rdx",
            "rbx",
            "rsp",
            "rbp",
            "rsi",
            "rdi",
            "r8",
            "r9",
            "r10",
            "r11",
            "r12",
            "r13",
            "r14",
            "r15",
            "rflags",
            "xmm0_lo",
            "xmm0_hi",
            "xmm1_lo",
            "xmm1_hi",
            "xmm2_lo",
            "xmm2_hi",
            "xmm3_lo",
            "xmm3_hi",
            "xmm4_lo",
            "xmm4_hi",
            "xmm5_lo",
            "xmm5_hi",
            "xmm6_lo",
            "xmm6_hi",
            "xmm7_lo",
            "xmm7_hi",
            "xmm8_lo",
            "xmm8_hi",
            "xmm9_lo",
            "xmm9_hi",
            "xmm10_lo",
            "xmm10_hi",
            "xmm11_lo",
            "xmm11_hi",
            "xmm12_lo",
            "xmm12_hi",
            "xmm13_lo",
            "xmm13_hi",
            "xmm14_lo",
            "xmm14_hi",
            "xmm15_lo",
            "xmm15_hi",
            "mxcsr",
            "ymm0_upper_lo",
            "ymm0_upper_hi",
            "ymm1_upper_lo",
            "ymm1_upper_hi",
            "ymm2_upper_lo",
            "ymm2_upper_hi",
            "ymm3_upper_lo",
            "ymm3_upper_hi",
            "ymm4_upper_lo",
            "ymm4_upper_hi",
            "ymm5_upper_lo",
            "ymm5_upper_hi",
            "ymm6_upper_lo",
            "ymm6_upper_hi",
            "ymm7_upper_lo",
            "ymm7_upper_hi",
            "ymm8_upper_lo",
            "ymm8_upper_hi",
            "ymm9_upper_lo",
            "ymm9_upper_hi",
            "ymm10_upper_lo",
            "ymm10_upper_hi",
            "ymm11_upper_lo",
            "ymm11_upper_hi",
            "ymm12_upper_lo",
            "ymm12_upper_hi",
            "ymm13_upper_lo",
            "ymm13_upper_hi",
            "ymm14_upper_lo",
            "ymm14_upper_hi",
            "ymm15_upper_lo",
            "ymm15_upper_hi",
            "st0",
            "st1",
            "st2",
            "st3",
            "st4",
            "st5",
            "st6",
            "st7",
            "x87_depth",
            "x87_control",
            "x87_status",
            "fs_base",
            "gs_base",
        ]
    }
    fn reg(&self, i: usize) -> u64 {
        if i == 93 {
            self.fs
        } else if i == 94 {
            self.gs
        } else if i == 91 {
            self.fpu.control as u64
        } else if i == 92 {
            self.fpu.status_word() as u64
        } else if i == 90 {
            self.fpu.depth as u64
        } else if (82..90).contains(&i) {
            self.fpu.st[i - 82]
        } else if i >= 50 {
            vector::half(&self.upper, i - 50)
        } else if i == 49 {
            self.mxcsr
        } else if i < 17 {
            self.r[i]
        } else {
            vector::half(&self.xmm, i - 17)
        }
    }
    fn set_reg(&mut self, i: usize, v: u64) {
        if i == 93 {
            self.fs = v;
        } else if i == 94 {
            self.gs = v;
        } else if i == 91 {
            self.fpu.control = v as u16;
        } else if i == 92 {
            self.fpu.status = v as u16 & !0x3800;
        } else if i == 90 {
            self.fpu.depth = v.min(8) as usize;
        } else if (82..90).contains(&i) {
            self.fpu.st[i - 82] = v;
        } else if i >= 50 {
            vector::set_half(&mut self.upper, i - 50, v);
        } else if i == 49 {
            self.mxcsr = v & 0xffff;
        } else if let Some(r) = self.r.get_mut(i) {
            *r = v;
        } else {
            vector::set_half(&mut self.xmm, i - 17, v);
        }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
    fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }
    fn reset(&mut self, pc: u64, sp: u64) {
        self.pc = pc;
        self.r = [0; 17];
        self.xmm = [0; 16];
        self.mxcsr = 0x1f80;
        self.upper.fill(0);
        (self.fs, self.gs) = (0, 0);
        self.fpu = x87::Stack::default();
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
            0xc2 | 0xc3 => Flow::Return,
            _ => Flow::Other,
        }
    }
    fn indirect(&self, mem: &Memory) -> bool {
        let Ok(mut d) = Decoder::new(self.pc, mem) else {
            return false;
        };
        d.op == 0xff && d.byte(mem).is_ok_and(|m| matches!(m >> 3 & 7, 2 | 4))
    }
    fn syscall(&mut self, mem: &mut Memory, out: &mut Vec<u8>) -> Result<Option<i64>, Fault> {
        // arch_prctl(ARCH_SET_GS / ARCH_SET_FS): where thread-local storage is
        if self.r[0] == 158 && matches!(self.r[7], 0x1001 | 0x1002) {
            if self.r[7] == 0x1001 {
                self.gs = self.r[6];
            } else {
                self.fs = self.r[6];
            }
            self.r[0] = 0;
            return Ok(None);
        }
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
        d.segment = match d.segment_prefix {
            0x64 => self.fs,
            0x65 => self.gs,
            _ => 0,
        };
        let size = if d.rex & 8 != 0 {
            8
        } else if d.word {
            2
        } else {
            4
        };
        let op = d.op;
        let bad = Trap::Illegal(op as u32);
        let reg = d.base(op);
        if d.prefix == 0x66 && matches!(op, 0x50..=0x5f | 0xc9) {
            return Err(bad);
        }
        match op {
            0xd8..=0xdf if d.prefix == 0 => self.x87(mem, &mut d)?,
            0xc4 | 0xc5 if d.prefix == 0 && d.rex == 0 => self.avx(mem, &mut d)?,
            0x90 if d.rex & 1 == 0 => {}
            0xa4..=0xa7 | 0xaa..=0xaf => self.string(mem, &mut d, size)?,
            // `rep ret` and the MPX `bnd` forms of branches do what the plain ones do
            _ if matches!(d.prefix, 0xf2 | 0xf3)
                && !matches!(op, 0x0f | 0xc2 | 0xc3 | 0xe8 | 0xe9 | 0xff) =>
            {
                return Err(bad);
            }
            0x90..=0x97 => {
                let (a, b) = (self.r[0], self.r[reg]);
                self.write(mem, Operand::Reg(0), size, b)?;
                self.write(mem, Operand::Reg(reg), size, a)?;
            }
            0x86 | 0x87 => self.exchange(mem, &mut d, op, size)?,
            0x63 => {
                let mr = d.byte(mem)?;
                let dst = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
                let len = size.min(4);
                let src = d.sized_operand(mem, &self.r, mr, 0, len)?;
                let v = self.read(mem, &src, len)?;
                self.write(mem, Operand::Reg(dst), size, signed(v, len) as u64)?;
            }
            0x68 | 0x6a if !d.word => {
                let len = if op == 0x6a { 1 } else { 4 };
                let v = d.immediate(mem, len)?;
                self.push(mem, signed(v, len) as u64)?;
            }
            0x8f if !d.word => {
                let mr = d.byte(mem)?;
                if mr & 0x38 != 0 {
                    return Err(bad);
                }
                let v = self.read(mem, &Operand::Addr(self.r[SP]), 8)?;
                // an address based on rsp is computed after the increment
                self.r[SP] = self.r[SP].wrapping_add(8);
                let dst = d.operand(mem, &self.r, mr, 0)?;
                self.write(mem, dst, 8, v)?;
            }
            0x9e | 0x9f => {
                let bits = SF | ZF | AF | PF | CF;
                if op == 0x9e {
                    self.r[FLAGS] = (self.r[FLAGS] & !bits) | ((self.r[0] >> 8) & bits);
                } else {
                    let ah = (self.r[FLAGS] & bits) | 2;
                    self.r[0] = (self.r[0] & !0xff00) | (ah << 8);
                }
            }
            0xd7 => {
                let offset = self.r[3].wrapping_add(self.r[0] & 255);
                let offset = if d.addr32 {
                    offset & 0xffff_ffff
                } else {
                    offset
                };
                let byte = self.read(mem, &Operand::Addr(d.segment.wrapping_add(offset)), 1)?;
                self.r[0] = (self.r[0] & !255) | byte;
            }
            0x9c if !d.word => self.push(mem, self.r[FLAGS])?,
            0x9d if !d.word => {
                let v = self.read(mem, &Operand::Addr(self.r[SP]), 8)?;
                self.r[SP] = self.r[SP].wrapping_add(8);
                let kept = CF | PF | AF | ZF | SF | OF | general::DF;
                self.r[FLAGS] = v & kept | 2;
            }
            0xfc => self.r[FLAGS] &= !general::DF,
            0xfd => self.r[FLAGS] |= general::DF,
            0xc2 => {
                let extra = u16::from_le_bytes(d.bytes(mem)?);
                let v = self.read(mem, &Operand::Addr(self.r[SP]), 8)?;
                self.r[SP] = self.r[SP].wrapping_add(8 + u64::from(extra));
                d.next = v;
            }
            0xf8 => self.r[FLAGS] &= !CF,
            0xf9 => self.r[FLAGS] |= CF,
            0xf5 => self.r[FLAGS] ^= CF,
            0xcc => {
                self.pc = d.next;
                return Err(Trap::Break);
            }
            0x0f => match d.byte(mem)? {
                0xc2 => self.fp_compare(mem, &mut d, None)?,
                0x3a if d.prefix == 0x66 && matches!(d.peek(mem)?, 0x0c..=0x0e) => {
                    let op = d.byte(mem)?;
                    self.sse_blend(mem, &mut d, op)?;
                }
                0x38 if d.prefix == 0x66 && matches!(d.peek(mem)?, 0x10 | 0x14 | 0x15) => {
                    let op = d.byte(mem)?;
                    self.sse_blend(mem, &mut d, op)?;
                }
                0x3a if d.prefix == 0x66 && matches!(d.peek(mem)?, 0x08..=0x0b) => {
                    let op = d.byte(mem)?;
                    self.sse_round(mem, &mut d, op)?;
                }
                code @ (0xc4 | 0xc5 | 0x3a) if d.prefix == 0x66 => {
                    let op = if code == 0x3a { d.byte(mem)? } else { code };
                    if code == 0x3a && !matches!(op,0x14..=0x17 | 0x20..=0x22) {
                        return Err(Trap::Illegal(op.into()));
                    }
                    self.element_transfer(mem, &mut d, op, None)?;
                }
                0x38 if matches!(d.prefix, 0x66 | 0xf3) && d.peek(mem)? == 0xf6 => {
                    d.byte(mem)?;
                    self.adx(mem, &mut d)?;
                }
                0x38 if d.prefix == 0xf2 && matches!(d.peek(mem)?, 0xf0 | 0xf1) => {
                    self.crc32(mem, &mut d, size)?;
                }
                code if Self::is_simd(code, d.prefix) => self.simd(mem, &mut d, code)?,
                // prefetches, hint NOPs and the multi-byte NOP: only the length matters
                0x0d | 0x18..=0x1f => {
                    let mr = d.byte(mem)?;
                    d.operand(mem, &self.r, mr, 0)?;
                }
                // LFENCE, MFENCE, SFENCE order nothing on one hart
                0xae if d.prefix == 0 && d.peek(mem)? >= 0xe8 => {
                    d.byte(mem)?;
                }
                code @ (0xbc | 0xbd) if d.prefix != 0xf2 => {
                    self.bit_scan(mem, &mut d, code, size)?;
                }
                0xb8 if d.prefix == 0xf3 => self.bit_scan(mem, &mut d, 0xb8, size)?,
                code @ (0xb0 | 0xb1 | 0xc0 | 0xc1) if !matches!(d.prefix, 0xf2 | 0xf3) => {
                    self.exchange(mem, &mut d, code, size)?;
                }
                code @ 0xc8..=0xcf if !d.word => {
                    let i = d.base(code);
                    self.r[i] = if size == 8 {
                        self.r[i].swap_bytes()
                    } else {
                        (self.r[i] as u32).swap_bytes().into()
                    };
                }
                code @ (0x5a | 0x5b | 0xe6) if code != 0x5a || matches!(d.prefix, 0 | 0x66) => {
                    let pp = match d.prefix {
                        0 => 0,
                        0x66 => 1,
                        0xf3 => 2,
                        _ => 3,
                    };
                    self.packed_convert(mem, &mut d, code, pp, None)?;
                }
                code @ (0x2a | 0x2c | 0x2d | 0x5a) if matches!(d.prefix, 0xf2 | 0xf3) => {
                    self.scalar_fp(mem, &mut d, code, None)?;
                }
                code @ (0x2e | 0x2f) if matches!(d.prefix, 0 | 0x66) => {
                    self.scalar_fp(mem, &mut d, code, None)?;
                }
                0xae if d.prefix == 0 => {
                    let mr = d.byte(mem)?;
                    let Operand::Addr(addr) = d.operand(mem, &self.r, mr, 0)? else {
                        return Err(bad);
                    };
                    match mr >> 3 & 7 {
                        2 => {
                            let v = mem.read_u32(addr)?;
                            if v > 0xffff {
                                return Err(bad);
                            }
                            self.mxcsr = v as u64;
                        }
                        3 => self.write(mem, Operand::Addr(addr), 4, self.mxcsr)?,
                        _ => return Err(bad),
                    }
                }
                code @ (0x10 | 0x11 | 0x28 | 0x29 | 0x54..=0x59 | 0x5c | 0x5e) => {
                    self.sse(mem, &mut d, code)?;
                }
                _ if matches!(d.prefix, 0xf2 | 0xf3) => return Err(bad),
                5 => {
                    self.pc = d.next;
                    self.r[1] = d.next;
                    self.r[11] = self.r[FLAGS];
                    return Err(Trap::Syscall);
                }
                code @ 0x40..=0x4f => {
                    let mr = d.byte(mem)?;
                    let dst = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
                    let src = d.operand(mem, &self.r, mr, 0)?;
                    // CMOV loads even when the condition is false. A 32-bit
                    // destination still clears its high half.
                    let v = self.read(mem, &src, size)?;
                    self.write(
                        mem,
                        Operand::Reg(dst),
                        size,
                        if self.cond(code) { v } else { self.r[dst] },
                    )?;
                }
                code @ 0x90..=0x9f => {
                    let mr = d.byte(mem)?;
                    let dst = d.sized_operand(mem, &self.r, mr, 0, 1)?;
                    self.write(mem, dst, 1, u64::from(self.cond(code)))?;
                }
                code @ (0xa3 | 0xab | 0xb3 | 0xbb | 0xba) => {
                    let mr = d.byte(mem)?;
                    let immediate = code == 0xba;
                    let kind = if immediate {
                        mr >> 3 & 7
                    } else {
                        code >> 3 & 7
                    };
                    if kind < 4 {
                        return Err(bad);
                    }
                    let mut dst = d.operand(mem, &self.r, mr, u64::from(immediate))?;
                    let bits = (size * 8) as i64;
                    let offset = if immediate {
                        d.byte(mem)? as i64
                    } else {
                        let i = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
                        let v = signed(self.r[i], size);
                        // A register offset addresses a signed bit string in memory.
                        if let Operand::Addr(addr) = &mut dst {
                            *addr = addr.wrapping_add_signed(v.div_euclid(bits) * size as i64);
                        }
                        v
                    };
                    let bit = 1u64 << offset.rem_euclid(bits);
                    let value = self.read(mem, &dst, size)?;
                    if kind != 4 {
                        let new = match kind {
                            5 => value | bit,
                            6 => value & !bit,
                            _ => value ^ bit,
                        };
                        self.write(mem, dst, size, new)?;
                    }
                    self.r[FLAGS] = self.r[FLAGS] & !CF | u64::from(value & bit != 0);
                }
                code @ (0xa4 | 0xa5 | 0xac | 0xad) => {
                    let mr = d.byte(mem)?;
                    let src = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
                    let imm = code & 1 == 0;
                    let dst = d.operand(mem, &self.r, mr, imm as u64)?;
                    let count = if imm { d.byte(mem)? } else { self.r[1] as u8 }
                        & if size == 8 { 63 } else { 31 };
                    let a = self.read(mem, &dst, size)?;
                    let v = self.double_shift(a, self.r[src], size, count, code & 8 != 0);
                    self.write(mem, dst, size, v)?;
                }
                code @ (0xb6 | 0xb7 | 0xbe | 0xbf) => {
                    let mr = d.byte(mem)?;
                    let dst = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
                    let from = 1 + (code & 1) as usize;
                    let src = d.sized_operand(mem, &self.r, mr, 0, from)?;
                    let v = self.read(mem, &src, from)?;
                    self.write(
                        mem,
                        Operand::Reg(dst),
                        size,
                        if code & 8 != 0 {
                            signed(v, from) as u64
                        } else {
                            v
                        },
                    )?;
                }
                0xaf => {
                    let mr = d.byte(mem)?;
                    let dst = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
                    let src = d.operand(mem, &self.r, mr, 0)?;
                    let b = self.read(mem, &src, size)?;
                    let v = self.product(self.r[dst], b, size, true);
                    self.write(mem, Operand::Reg(dst), size, v as u64)?;
                }
                c @ 0x80..=0x8f => {
                    let off = d.disp(mem)?;
                    if self.cond(c) {
                        d.next = d.next.wrapping_add(off);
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
            0xe0..=0xe3 => {
                let off = d.byte(mem)? as i8 as u64;
                let mask = if d.addr32 { u32::MAX as u64 } else { u64::MAX };
                let take = if op == 0xe3 {
                    self.r[1] & mask == 0
                } else {
                    self.r[1] = self.r[1].wrapping_sub(1) & mask;
                    let zero = self.r[FLAGS] & ZF != 0;
                    self.r[1] != 0 && (op == 0xe2 || zero == (op == 0xe1))
                };
                if take {
                    d.next = d.next.wrapping_add(off);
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
            0x98 | 0x99 => {
                let (dest, v) = if op == 0x98 {
                    (0, signed(self.r[0], size / 2) as u64)
                } else {
                    (2, (signed(self.r[0], size) >> 63) as u64)
                };
                self.write(mem, Operand::Reg(dest), size, v)?;
            }
            0x69 | 0x6b => {
                let mr = d.byte(mem)?;
                let dst = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
                let len = if op == 0x6b { 1 } else { size.min(4) };
                let src = d.operand(mem, &self.r, mr, len as u64)?;
                let imm = signed(d.immediate(mem, len)?, len) as u64;
                let a = self.read(mem, &src, size)?;
                let v = self.product(a, imm, size, true);
                self.write(mem, Operand::Reg(dst), size, v as u64)?;
            }
            0xf6 | 0xf7 => self.group3(mem, &mut d, size)?,
            0xfe | 0xff => self.group5(mem, &mut d, size)?,
            0xc0 | 0xc1 | 0xd0..=0xd3 => {
                let mr = d.byte(mem)?;
                let size = if op & 1 == 0 { 1 } else { size };
                let dst = d.sized_operand(mem, &self.r, mr, u64::from(op < 0xd0), size)?;
                let count = match op {
                    0xc0 | 0xc1 => d.byte(mem)?,
                    0xd0 | 0xd1 => 1,
                    _ => self.r[1] as u8,
                };
                let a = self.read(mem, &dst, size)?;
                let v = self.shift(mr >> 3 & 7, a, size, count);
                self.write(mem, dst, size, v)?;
            }
            0xb0..=0xbf => {
                let size = if op < 0xb8 { 1 } else { size };
                let v = if size == 8 {
                    u64::from_le_bytes(d.bytes(mem)?)
                } else {
                    d.immediate(mem, size)?
                };
                self.write(mem, d.register(reg, size), size, v)?;
            }
            4 | 5 | 12 | 13 | 0x14 | 0x15 | 0x1c | 0x1d | 0x24 | 0x25 | 0x2c | 0x2d | 0x34
            | 0x35 | 0x3c | 0x3d | 0xa8 | 0xa9 => {
                let size = if op & 1 == 0 { 1 } else { size };
                let b = d.immediate(mem, size)?;
                let kind = if op >= 0xa8 { 4 } else { op >> 3 };
                let v = self.alu(kind, self.r[0], b, size);
                if kind != 7 && op < 0xa8 {
                    self.write(mem, Operand::Reg(0), size, v)?;
                }
            }
            0x88..=0x8b
            | 0x8d
            | 0xc6
            | 0xc7
            | 0x80
            | 0x81
            | 0x83..=0x85
            | 0..=3
            | 8..=11
            | 0x10..=0x13
            | 0x18..=0x1b
            | 0x20..=0x23
            | 0x28..=0x2b
            | 0x30..=0x33
            | 0x38..=0x3b => {
                let size = if op & 1 == 0 { 1 } else { size };
                let mr = d.byte(mem)?;
                let ext = mr >> 3 & 7;
                let i = (ext | (d.rex & 4) << 1) as usize;
                let tail = match op {
                    0xc6 | 0xc7 | 0x80 | 0x81 => size.min(4) as u64,
                    0x83 => 1,
                    _ => 0,
                };
                let rm = d.sized_operand(mem, &self.r, mr, tail, size)?;
                let other = d.register(i, size);
                match op {
                    0x8d => {
                        let Operand::Addr(a) = rm else {
                            return Err(bad);
                        };
                        self.write(mem, Operand::Reg(i), size, a.wrapping_sub(d.segment))?;
                    }
                    0x88 | 0x89 => {
                        let v = self.read(mem, &other, size)?;
                        self.write(mem, rm, size, v)?;
                    }
                    0x8a | 0x8b => {
                        let v = self.read(mem, &rm, size)?;
                        self.write(mem, other, size, v)?;
                    }
                    0xc6 | 0xc7 if ext == 0 => {
                        let v = d.immediate(mem, size)?;
                        self.write(mem, rm, size, v)?;
                    }
                    0xc6 | 0xc7 => return Err(bad),
                    _ => {
                        let kind = match op {
                            0x80 | 0x81 | 0x83 => ext,
                            0x84 | 0x85 => 4,
                            _ => op >> 3,
                        };
                        let (dst, b) = match op {
                            0x80 | 0x81 => (rm, d.immediate(mem, size)?),
                            0x83 => (rm, d.byte(mem)? as i8 as u64),
                            _ if op & 2 != 0 => (other, self.read(mem, &rm, size)?),
                            _ => (rm, self.read(mem, &other, size)?),
                        };
                        let a = self.read(mem, &dst, size)?;
                        let v = self.alu(kind, a, b, size);
                        if kind != 7 && !matches!(op, 0x84 | 0x85) {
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
