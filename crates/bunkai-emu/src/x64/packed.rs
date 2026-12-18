//! Shared SSE and VEX conversions, including operations that change vector length.
use super::*;

fn round_mode(value: f64, mode: u64) -> f64 {
    match mode {
        0 => value.round_ties_even(),
        1 => value.floor(),
        2 => value.ceil(),
        _ => value.trunc(),
    }
}

impl X64 {
    pub(super) fn sse_blend(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        op: u8,
    ) -> Result<(), Trap> {
        let bits = match op {
            0x0c | 0x14 => 32,
            0x0d | 0x15 => 64,
            0x0e => 16,
            0x10 => 8,
            _ => unreachable!(),
        };
        let immediate = op < 0x10;
        let mr = d.byte(mem)?;
        let reg = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, u64::from(immediate))?;
        // Read the implicit mask before overwriting a possible XMM0 destination.
        let control = if immediate {
            u128::from(d.byte(mem)?)
        } else {
            self.xmm[0]
        };
        let src = self.vector_source(mem, rm, 16)?;
        let source = u128::from_le_bytes(src[..16].try_into().unwrap());
        let mut mask = 0;
        for lane in 0..128 / bits {
            let bit = if immediate {
                lane
            } else {
                (lane + 1) * bits - 1
            };
            if control & (1 << bit) != 0 {
                mask |= vector::low(bits) << (bits * lane);
            }
        }
        self.xmm[reg] = (self.xmm[reg] & !mask) | (source & mask);
        Ok(())
    }

    pub(super) fn sse_round(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        op: u8,
    ) -> Result<(), Trap> {
        let mr = d.byte(mem)?;
        let reg = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, 1)?;
        let imm = d.byte(mem)?;
        let mode = if imm & 4 != 0 {
            self.mxcsr >> 13 & 3
        } else {
            u64::from(imm & 3)
        };
        let bits = if op & 1 == 0 { 32 } else { 64 };
        let width = if op & 2 == 0 { 128 } else { bits };
        let src = self.vector_source(mem, rm, width / 8)?;
        let input = u128::from_le_bytes(src[..16].try_into().unwrap());
        let mut out = self.xmm[reg] & !vector::low(width);
        for shift in (0..width).step_by(bits) {
            let raw = ((input >> shift) & vector::low(bits)) as u64;
            let lane = self.round_lane(raw, bits, mode, imm & 8 != 0);
            out |= u128::from(lane) << shift;
        }
        self.xmm[reg] = out;
        Ok(())
    }

    fn round_lane(&mut self, raw: u64, bits: usize, mode: u64, suppress: bool) -> u64 {
        let frac = if bits == 32 { 23 } else { 52 };
        let sign = 1u64 << (bits - 1);
        let magnitude = raw & !sign;
        if magnitude > sign - (1 << frac) {
            let quiet = 1 << (frac - 1);
            if raw & quiet == 0 {
                self.mxcsr |= 1;
            }
            return raw | quiet;
        }
        // Denormals-are-zero preserves the sign and does not raise precision.
        if self.mxcsr & 64 != 0 && magnitude < 1 << frac {
            return raw & sign;
        }
        let value = if bits == 32 {
            f32::from_bits(raw as u32) as f64
        } else {
            f64::from_bits(raw)
        };
        let result = round_mode(value, mode);
        if !suppress && result != value {
            self.mxcsr |= 32;
        }
        if bits == 32 {
            u64::from((result as f32).to_bits())
        } else {
            result.to_bits()
        }
    }

    pub(super) fn fp_integer(&mut self, value: f64, int_size: usize, truncate: bool) -> u64 {
        let mode = if truncate { 3 } else { self.mxcsr >> 13 & 3 };
        let rounded = round_mode(value, mode);
        let limit = (1u64 << (int_size * 8 - 1)) as f64;
        if !(-limit..limit).contains(&rounded) {
            self.mxcsr |= 1;
            1u64 << (int_size * 8 - 1)
        } else {
            if rounded != value {
                self.mxcsr |= 32;
            }
            rounded as i64 as u64
        }
    }
    pub(super) fn vector_source(
        &self,
        mem: &mut Memory,
        src: Operand,
        bytes: usize,
    ) -> Result<[u8; 32], Trap> {
        let mut buf = [0; 32];
        match src {
            Operand::Reg(i) => {
                buf[..16].copy_from_slice(&self.xmm[i].to_le_bytes());
                buf[16..].copy_from_slice(&self.upper[i].to_le_bytes());
            }
            Operand::Addr(addr) => mem.read(addr, &mut buf[..bytes])?,
            _ => unreachable!(),
        }
        Ok(buf)
    }

    // None selects legacy SSE. VEX.L controls the larger of the two operands.
    pub(super) fn packed_convert(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        op: u8,
        pp: u8,
        vex: Option<bool>,
    ) -> Result<(), Trap> {
        let (input, output) = match (op, pp) {
            (0x5a, 0) | (0xe6, 2) => (4, 8),
            (0x5a, 1) | (0xe6, 1 | 3) => (8, 4),
            (0x5b, 0..=2) => (4, 4),
            _ => return Err(Trap::Illegal(op as u32)),
        };
        let mr = d.byte(mem)?;
        let reg = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, 0)?;
        let count = if vex == Some(true) { 32 } else { 16 } / input.max(output);
        let buf = self.vector_source(mem, rm, input * count)?;
        let mut out = [0u8; 32];
        for i in 0..count {
            let mut raw = [0; 8];
            raw[..input].copy_from_slice(&buf[i * input..][..input]);
            let v = u64::from_le_bytes(raw);
            let value = match (op, pp) {
                (0x5a, 0) => (f32::from_bits(v as u32) as f64).to_bits(),
                (0x5a, 1) => (f64::from_bits(v) as f32).to_bits() as u64,
                (0x5b, 0) => (v as i32 as f32).to_bits() as u64,
                (0xe6, 2) => (v as i32 as f64).to_bits(),
                _ => self.fp_integer(
                    vector::scalar(v, input == 8),
                    4,
                    matches!((op, pp), (0x5b, 2) | (0xe6, 1)),
                ),
            };
            out[i * output..][..output].copy_from_slice(&value.to_le_bytes()[..output]);
        }
        self.xmm[reg] = u128::from_le_bytes(out[..16].try_into().unwrap());
        if vex.is_some() {
            self.upper[reg] = u128::from_le_bytes(out[16..].try_into().unwrap());
        }
        Ok(())
    }

    pub(super) fn fp_compare(
        &mut self,
        mem: &mut Memory,
        d: &mut Decoder,
        vex: Option<(usize, bool)>,
    ) -> Result<(), Trap> {
        let mr = d.byte(mem)?;
        let reg = (mr >> 3 & 7 | (d.rex & 4) << 1) as usize;
        let rm = d.operand(mem, &self.r, mr, 1)?;
        let predicate = d.byte(mem)? & if vex.is_some() { 31 } else { 7 };
        let (lhs, wide) = vex.unwrap_or((reg, false));
        let double = matches!(d.prefix, 0x66 | 0xf2);
        let bits = if double { 64 } else { 32 };
        let width = if matches!(d.prefix, 0xf2 | 0xf3) {
            bits
        } else {
            128
        };
        let src = self.vector_source(mem, rm, if wide { 32 } else { width / 8 })?;
        // Predicates 16..31 have the same truth values but reverse the
        // signaling behavior for quiet NaNs.
        let signaling = matches!(predicate & 3, 1 | 2) ^ (predicate & 16 != 0);
        let mut compare = |a: u128, bytes: &[u8]| {
            let b = u128::from_le_bytes(bytes.try_into().unwrap());
            let mut out = a & !vector::low(width);
            for shift in (0..width).step_by(bits) {
                let (x, y) = ((a >> shift) as u64, (b >> shift) as u64);
                let cmp = vector::scalar(x, double).partial_cmp(&vector::scalar(y, double));
                if cmp.is_none()
                    && (signaling
                        || vector::signaling_nan(x, double)
                        || vector::signaling_nan(y, double))
                {
                    self.mxcsr |= 1;
                }
                use std::cmp::Ordering::*;
                let yes = match predicate & 15 {
                    0 => cmp == Some(Equal),
                    1 => cmp == Some(Less),
                    2 => matches!(cmp, Some(Less | Equal)),
                    3 => cmp.is_none(),
                    4 => cmp != Some(Equal),
                    5 => cmp != Some(Less),
                    6 => matches!(cmp, None | Some(Greater)),
                    7 => cmp.is_some(),
                    8 => matches!(cmp, None | Some(Equal)),
                    9 => matches!(cmp, None | Some(Less)),
                    10 => cmp != Some(Greater),
                    11 => false,
                    12 => matches!(cmp, Some(Less | Greater)),
                    13 => matches!(cmp, Some(Equal | Greater)),
                    14 => cmp == Some(Greater),
                    _ => true,
                };
                if yes {
                    out |= vector::low(bits) << shift;
                }
            }
            out
        };
        let lo = compare(self.xmm[lhs], &src[..16]);
        let hi = if wide {
            compare(self.upper[lhs], &src[16..])
        } else {
            0
        };
        self.xmm[reg] = lo;
        if vex.is_some() {
            self.upper[reg] = hi;
        }
        Ok(())
    }
}
