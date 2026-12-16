//! Little-endian A64 integer subset.
use crate::{Cpu, Fault, Flow, Memory, Trap};

#[derive(Default)]
pub(crate) struct Arm64 {
    // x0..x30, sp, nzcv. Keeping flags visible also makes reverse steps precise.
    r: [u64; 32],
    flags: u64,
    pc: u64,
}

fn signed(v: u32, n: u32) -> u64 {
    ((v << (32 - n)) as i32 >> (32 - n)) as u64
}

impl Arm64 {
    fn x(&self, i: usize) -> u64 {
        if i == 31 { 0 } else { self.r[i] }
    }
    fn put(&mut self, i: usize, v: u64) {
        if i != 31 {
            self.r[i] = v
        }
    }
    fn cond(&self, c: u32) -> bool {
        let [n, z, carry, v] = [31, 30, 29, 28].map(|i| self.flags & (1u64 << i) != 0);
        let yes = match c >> 1 {
            0 => z,
            1 => carry,
            2 => n,
            3 => v,
            4 => carry && !z,
            5 => n == v,
            6 => n == v && !z,
            _ => return true,
        };
        yes ^ (c & 1 != 0)
    }
    fn fetch(&self, mem: &Memory) -> Result<u32, Trap> {
        if self.pc & 3 != 0 {
            return Err(Trap::Misaligned(self.pc));
        }
        let mut b = [0; 4];
        mem.fetch(self.pc, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }
}
impl Cpu for Arm64 {
    fn bits(&self) -> u32 {
        64
    }
    fn reg_names(&self) -> &'static [&'static str] {
        &[
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25",
            "x26", "x27", "x28", "x29", "x30", "sp", "nzcv",
        ]
    }
    fn reg(&self, i: usize) -> u64 {
        if i == 32 {
            self.flags
        } else {
            self.r.get(i).copied().unwrap_or(0)
        }
    }
    fn set_reg(&mut self, i: usize, v: u64) {
        if i == 32 {
            self.flags = v & 0xf0000000
        } else if i < 32 {
            self.r[i] = v
        }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
    fn set_pc(&mut self, pc: u64) {
        self.pc = pc
    }
    fn reset(&mut self, pc: u64, sp: u64) {
        *self = Self::default();
        self.pc = pc;
        self.r[31] = sp;
    }
    fn flow(&self, mem: &Memory) -> Flow {
        match self.fetch(mem) {
            Ok(w) if w >> 26 == 0x25 || w & 0xfffffc1f == 0xd63f0000 => Flow::Call,
            Ok(w) if w & 0xfffffc1f == 0xd65f0000 => Flow::Return,
            _ => Flow::Other,
        }
    }
    fn syscall(&mut self, mem: &mut Memory, out: &mut Vec<u8>) -> Result<Option<i64>, Fault> {
        let (ret, exit) =
            crate::cpu::linux(self.r[8], [self.r[0], self.r[1], self.r[2]], mem, out)?;
        self.r[0] = ret;
        Ok(exit)
    }
    fn step(&mut self, mem: &mut Memory) -> Result<(), Trap> {
        let w = self.fetch(mem)?;
        let d = (w & 31) as usize;
        let n = (w >> 5 & 31) as usize;
        let m = (w >> 16 & 31) as usize;
        let wide = w >> 31 != 0;
        let mask = if wide { u64::MAX } else { u32::MAX as u64 };
        let mut next = self.pc.wrapping_add(4);
        let illegal = Trap::Illegal(w);
        match w {
            0xd503201f => {}
            0xd4000001 => {
                self.pc = next;
                return Err(Trap::Syscall);
            }
            _ if w & 0xffe0001f == 0xd4200000 => {
                self.pc = next;
                return Err(Trap::Break);
            }
            _ if w & 0x7c000000 == 0x14000000 => {
                if wide {
                    self.r[30] = next;
                }
                next = self.pc.wrapping_add(signed(w, 26) << 2);
            }
            _ if matches!(w & 0xfffffc1f, 0xd61f0000 | 0xd63f0000 | 0xd65f0000) => {
                let target = self.x(n);
                if target & 3 != 0 {
                    return Err(Trap::Misaligned(target));
                }
                if w & 0xfffffc1f == 0xd63f0000 {
                    self.r[30] = next;
                }
                next = target;
            }
            _ if w & 0xff000010 == 0x54000000 || w & 0x7e000000 == 0x34000000 => {
                let take = if w >> 24 == 0x54 {
                    self.cond(w & 15)
                } else {
                    (self.x(d) & mask == 0) == (w >> 24 & 1 == 0)
                };
                if take {
                    next = self.pc.wrapping_add(signed(w >> 5, 19) << 2);
                }
            }
            _ if w & 0x1f000000 == 0x10000000 => {
                let off = signed((w >> 5 & 0x7ffff) << 2 | (w >> 29 & 3), 21);
                self.put(
                    d,
                    if wide {
                        (self.pc & !4095).wrapping_add(off << 12)
                    } else {
                        self.pc.wrapping_add(off)
                    },
                );
            }
            _ if w & 0x1f800000 == 0x12800000 => {
                let sh = (w >> 21 & 3) * 16;
                if !wide && sh >= 32 {
                    return Err(illegal);
                }
                let v = ((w >> 5 & 65535) as u64) << sh;
                let result = match w >> 29 & 3 {
                    0 => !v,
                    2 => v,
                    3 => self.x(d) & !(65535u64 << sh) | v,
                    _ => return Err(illegal),
                };
                self.put(d, result & mask);
            }
            _ if w & 0x1f800000 == 0x11000000 || w & 0x1fe0fc00 == 0x0b000000 => {
                let imm = w >> 24 & 31 == 17;
                let a = if imm { self.r[n] } else { self.x(n) } & mask;
                let b = if imm {
                    ((w >> 10 & 4095) as u64) << ((w >> 22 & 1) * 12)
                } else {
                    self.x(m) & mask
                };
                let sub = w >> 30 & 1 != 0;
                let res = if sub {
                    a.wrapping_sub(b)
                } else {
                    a.wrapping_add(b)
                } & mask;
                if w >> 29 & 1 != 0 {
                    let sign = mask ^ (mask >> 1);
                    let carry = if sub { a >= b } else { res < a };
                    let overflow = ((a ^ res) & (if sub { a ^ b } else { !(a ^ b) }) & sign) != 0;
                    self.flags = ((res & sign != 0) as u64) << 31
                        | ((res == 0) as u64) << 30
                        | (carry as u64) << 29
                        | (overflow as u64) << 28;
                    self.put(d, res);
                } else if imm {
                    self.r[d] = res
                } else {
                    self.put(d, res)
                }
            }
            _ if w & 0x1fe0fc00 == 0x0a000000 => {
                let a = self.x(n);
                let b = self.x(m);
                self.put(
                    d,
                    match w >> 29 & 3 {
                        0 => a & b,
                        1 => a | b,
                        2 => a ^ b,
                        _ => return Err(illegal),
                    } & mask,
                )
            }
            _ if w & 0x7fe08000 == 0x1b000000 => self.put(
                d,
                self.x(n)
                    .wrapping_mul(self.x(m))
                    .wrapping_add(self.x((w >> 10 & 31) as usize))
                    & mask,
            ),
            _ if w & 0x3f800000 == 0x39000000 || w & 0x3fa0fc00 == 0x38206800 => {
                let len = 1usize << (w >> 30);
                let off = if w >> 24 & 1 != 0 {
                    (w >> 10 & 4095) as u64 * len as u64
                } else {
                    self.x(m)
                };
                let addr = self.r[n].wrapping_add(off);
                if w >> 22 & 1 != 0 {
                    let mut buf = [0; 8];
                    mem.read(addr, &mut buf[..len])?;
                    self.put(d, u64::from_le_bytes(buf))
                } else {
                    mem.fetch(addr, &mut [0; 8][..len])?;
                    mem.write(addr, &self.x(d).to_le_bytes()[..len])?
                }
            }
            _ if w & 0xfe000000 == 0xa8000000 => {
                let mode = w >> 23 & 3;
                let t = (w >> 10 & 31) as usize;
                let load = w >> 22 & 1 != 0;
                if mode == 0 || (load && t == d) || (mode != 2 && n != 31 && (n == t || n == d)) {
                    return Err(illegal);
                }
                let base = self.r[n];
                let updated = base.wrapping_add(signed(w >> 15, 7) << 3);
                let addr = if mode == 1 { base } else { updated };
                let mut bytes = [0; 16];
                if load {
                    mem.read(addr, &mut bytes)?;
                    self.put(d, u64::from_le_bytes(bytes[..8].try_into().unwrap()));
                    self.put(t, u64::from_le_bytes(bytes[8..].try_into().unwrap()));
                } else {
                    bytes[..8].copy_from_slice(&self.x(d).to_le_bytes());
                    bytes[8..].copy_from_slice(&self.x(t).to_le_bytes());
                    mem.fetch(addr, &mut [0; 16])?;
                    mem.write(addr, &bytes)?;
                }
                if mode != 2 {
                    self.r[n] = updated;
                }
            }
            _ => return Err(illegal),
        }
        self.pc = next;
        Ok(())
    }
}
