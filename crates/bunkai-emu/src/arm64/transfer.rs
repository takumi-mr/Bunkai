//! A64 integer and SIMD memory transfers.
use super::{Arm64, Memory, Trap, extend, signed};

impl Arm64 {
    pub(super) fn literal_load(&mut self, mem: &mut Memory, w: u32) -> Result<(), Trap> {
        let rt = (w & 31) as usize;
        let simd = w & (1 << 26) != 0;
        let opc = w >> 30;
        if opc == 3 {
            return Err(Trap::Illegal(w));
        }
        let len = if simd {
            4 << opc
        } else if opc == 1 {
            8
        } else {
            4
        };
        let addr = self.pc.wrapping_add(signed(w >> 5, 19) << 2);
        let mut buf = [0; 16];
        mem.read(addr, &mut buf[..len])?;
        let raw = u128::from_le_bytes(buf);
        if simd {
            self.v[rt] = raw;
        } else {
            self.put(
                rt,
                if opc == 2 {
                    raw as i32 as i64 as u64
                } else {
                    raw as u64
                },
            );
        }
        Ok(())
    }

    pub(super) fn pair_transfer(&mut self, mem: &mut Memory, w: u32) -> Result<(), Trap> {
        let simd = w & (1 << 26) != 0;
        let load = w & (1 << 22) != 0;
        let mode = w >> 23 & 3;
        let writeback = mode & 1 != 0;
        let rn = (w >> 5 & 31) as usize;
        let regs = [(w & 31) as usize, (w >> 10 & 31) as usize];
        let opc = w >> 30;
        let scale = match (simd, opc) {
            (true, 0..=2) => 2 + opc,
            (false, 0) => 2,
            (false, 1) if load && mode != 0 => 2, // LDPSW
            (false, 2) => 3,
            _ => return Err(Trap::Illegal(w)),
        };
        if (load && regs[0] == regs[1]) || (writeback && !simd && rn != 31 && regs.contains(&rn)) {
            return Err(Trap::Illegal(w));
        }
        // Non-temporal pairs have the same memory effects as offset pairs.
        let base = self.r[rn];
        let updated = base.wrapping_add(signed(w >> 15, 7) << scale);
        let addr = if mode == 1 { base } else { updated };
        let len = 1usize << scale;
        let mut buf = [0; 32];
        let bytes = &mut buf[..2 * len];
        // Check the whole pair before changing either register or memory.
        if load {
            mem.read(addr, bytes)?;
            for (reg, chunk) in regs.into_iter().zip(bytes.chunks_exact(len)) {
                let mut lane = [0; 16];
                lane[..len].copy_from_slice(chunk);
                let raw = u128::from_le_bytes(lane);
                if simd {
                    self.v[reg] = raw;
                } else {
                    self.put(
                        reg,
                        if opc == 1 {
                            raw as i32 as i64 as u64
                        } else {
                            raw as u64
                        },
                    );
                }
            }
        } else {
            mem.fetch(addr, bytes)?;
            for (reg, chunk) in regs.into_iter().zip(bytes.chunks_exact_mut(len)) {
                let raw = if simd {
                    self.v[reg]
                } else {
                    self.x(reg) as u128
                };
                chunk.copy_from_slice(&raw.to_le_bytes()[..len]);
            }
            mem.write(addr, bytes)?;
        }
        if writeback {
            self.r[rn] = updated;
        }
        Ok(())
    }

    pub(super) fn single_transfer(&mut self, mem: &mut Memory, w: u32) -> Result<(), Trap> {
        let illegal = Trap::Illegal(w);
        let rt = (w & 31) as usize;
        let rn = (w >> 5 & 31) as usize;
        let simd = w & (1 << 26) != 0;
        let opc = w >> 22 & 3;
        let size = w >> 30;
        let scale = if simd { size | ((opc & 2) << 1) } else { size };
        // SIMD Q uses size=0 and opc[1]. Integer signed loads select X or W.
        if scale > 4 || (!simd && ((opc >= 2 && size == 3) || (opc == 3 && size == 2))) {
            return Err(illegal);
        }
        let len = 1usize << scale;
        let base = self.r[rn];
        let mode = w >> 10 & 3;
        let (addr, writeback) = if w & (1 << 24) != 0 {
            (base.wrapping_add(u64::from(w >> 10 & 4095) << scale), None)
        } else if w & (1 << 21) != 0 {
            let option = w >> 13 & 7;
            if mode != 2 || option & 2 == 0 {
                return Err(illegal);
            }
            let rm = (w >> 16 & 31) as usize;
            let shift = if w & (1 << 12) != 0 { scale } else { 0 };
            (base.wrapping_add(extend(self.x(rm), option) << shift), None)
        } else {
            // Leave unprivileged encodings and constrained register overlaps unsupported.
            if mode == 2 || (mode != 0 && !simd && rn != 31 && rn == rt) {
                return Err(illegal);
            }
            let updated = base.wrapping_add(signed(w >> 12, 9));
            (
                if mode == 1 { base } else { updated },
                (mode != 0).then_some(updated),
            )
        };
        let load = if simd { opc & 1 != 0 } else { opc != 0 };
        let mut buf = [0; 16];
        if load {
            mem.read(addr, &mut buf[..len])?;
            let raw = u128::from_le_bytes(buf);
            if simd {
                self.v[rt] = raw;
            } else {
                let value = match opc {
                    2 => extend(raw as u64, 4 | size),
                    3 => extend(raw as u64, 4 | size) & 0xffff_ffff,
                    _ => raw as u64,
                };
                self.put(rt, value);
            }
        } else {
            let value = if simd {
                self.v[rt]
            } else {
                u128::from(self.x(rt))
            };
            mem.fetch(addr, &mut buf[..len])?;
            mem.write(addr, &value.to_le_bytes()[..len])?;
        }
        // Faulting accesses leave the base register intact.
        if let Some(updated) = writeback {
            self.r[rn] = updated;
        }
        Ok(())
    }
}
