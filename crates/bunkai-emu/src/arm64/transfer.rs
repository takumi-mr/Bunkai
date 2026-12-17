//! A64 integer and SIMD memory transfers.
use super::{Arm64, Memory, Trap, extend, signed};

impl Arm64 {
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
